package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/simclock"
)

// Chaos: things that go wrong in the world that are nobody's key change. They run on the sim
// clock, from the scenario's chaos list, and are done to the world for real (a vendor's server
// really stops answering; the gateway really comes back with a new host key). Each one is
// written to the world's chaos log (.sim/chaos.jsonl), which the referee reads so that it
// blames the failures they cause on them, not on keyrot. keyrot never reads that log: it has
// to cope with what it sees, as an EDT team would.

// Chaos kinds.
const (
	// ChaosVendorMaintenance: the vendor's server stops answering for For (the container is
	// paused: connections open, then nothing; its state, its Defender included, survives).
	// Our jobs time out; keyrot's own logins are inconclusive. Keep it well under two sim days:
	// past that, keyrot treats "nothing gets through" as a block and hands over to a person.
	ChaosVendorMaintenance = "vendor_maintenance"
	// ChaosGatewayHostKey: OUR gateway comes back from a rebuild with new host keys (nobody
	// kept the old ones). Every partner's known_hosts now rejects it: their transfers fail
	// before they log in, until each partner's people accept the new key (after their response
	// time, from the notice the gateway team sends). The restart also loses the gateway's
	// in-memory Defender state.
	ChaosGatewayHostKey = "gateway_host_key"
)

// ChaosSpec is one event in a scenario.
type ChaosSpec struct {
	Kind   string `yaml:"kind"`
	Vendor string `yaml:"vendor,omitempty"` // vendor_maintenance
	At     Dur    `yaml:"at"`               // sim time after the clock starts
	For    Dur    `yaml:"for,omitempty"`    // vendor_maintenance: how long
}

// ChaosRecord is one line of the chaos log. To is zero while the event is still going on.
type ChaosRecord struct {
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to,omitzero"`
	Note   string    `json:"note,omitempty"`
}

func (sc *Scenario) checkChaos() error {
	for i, c := range sc.Chaos {
		switch c.Kind {
		case ChaosVendorMaintenance:
			if _, ok := sc.Vendor(c.Vendor); !ok {
				return fmt.Errorf("chaos %d: vendor %q is not in the scenario", i, c.Vendor)
			}
			if c.For <= 0 || time.Duration(c.For) >= 48*time.Hour {
				return fmt.Errorf("chaos %d: vendor_maintenance needs a duration under two sim days (for)", i)
			}
		case ChaosGatewayHostKey:
			if c.Vendor != "" || c.For != 0 {
				return fmt.Errorf("chaos %d: gateway_host_key takes only at", i)
			}
		default:
			return fmt.Errorf("chaos %d: unknown kind %q", i, c.Kind)
		}
		if c.At < 0 {
			return fmt.Errorf("chaos %d: at must not be negative", i)
		}
	}
	return nil
}

func (c ChaosSpec) target() string {
	if c.Kind == ChaosVendorMaintenance {
		return "vendor-" + c.Vendor
	}
	return "gateway"
}

// chaosConfig wires the chaos runner to the world (host side: it drives docker compose, like
// world.sh does; it is the world's tooling, never keyrot's).
type chaosConfig struct {
	scenario    string
	clock       string
	log         string // .sim/chaos.jsonl
	partnersDir string // where each partner gets the gateway team's notice of the new host keys
	composeCmd  []string
	out         io.Writer
}

// runChaos plays the scenario's chaos list on the sim clock, then returns. Cancelled, it ends
// whatever is still going on (a paused vendor is unpaused) before it returns.
func runChaos(ctx context.Context, cfg chaosConfig) error {
	sc, err := LoadScenario(cfg.scenario)
	if err != nil {
		return err
	}
	clock, err := simclock.Load(cfg.clock)
	if err != nil {
		return err
	}
	events := slices.Clone(sc.Chaos)
	slices.SortStableFunc(events, func(a, b ChaosSpec) int { return cmp.Compare(a.At, b.At) })
	logf := func(format string, a ...any) {
		fmt.Fprintf(cfg.out, "[sim %s] chaos: %s\n", clock.Now().Format("2006-01-02 Mon 15:04"), fmt.Sprintf(format, a...))
	}
	type running struct {
		spec ChaosSpec
		rec  ChaosRecord
		end  time.Time
	}
	var open []running
	defer func() {
		// Never leave the world broken: a vendor stays paused across `world.sh seed` otherwise.
		for _, r := range open {
			if err := cfg.endEvent(context.WithoutCancel(ctx), r.spec); err != nil {
				logf("could not end %s on %s: %v", r.spec.Kind, r.spec.target(), err)
			}
			r.rec.To, r.rec.Note = clock.Now(), r.rec.Note+" (ended early: the run stopped)"
			_ = appendChaos(cfg.log, r.rec)
		}
	}()
	next := 0
	for {
		now := clock.Now()
		for next < len(events) && !now.Before(clock.SimEpoch.Add(time.Duration(events[next].At))) {
			c := events[next]
			next++
			rec := ChaosRecord{Kind: c.Kind, Target: c.target(), From: clock.Now()}
			logf("%s on %s begins", c.Kind, c.target())
			note, err := cfg.beginEvent(ctx, c, sc)
			if err != nil {
				return fmt.Errorf("chaos %s on %s: %w", c.Kind, c.target(), err)
			}
			rec.Note = note
			if c.Kind == ChaosGatewayHostKey { // over once the gateway is back (its effects are not)
				rec.To = clock.Now()
				logf("%s", note)
				if err := appendChaos(cfg.log, rec); err != nil {
					return err
				}
				continue
			}
			if err := appendChaos(cfg.log, rec); err != nil {
				return err
			}
			open = append(open, running{spec: c, rec: rec, end: rec.From.Add(time.Duration(c.For))})
		}
		for i := 0; i < len(open); {
			if now.Before(open[i].end) {
				i++
				continue
			}
			r := open[i]
			if err := cfg.endEvent(ctx, r.spec); err != nil {
				return fmt.Errorf("chaos %s on %s: ending: %w", r.spec.Kind, r.spec.target(), err)
			}
			r.rec.To = clock.Now()
			logf("%s on %s ends", r.spec.Kind, r.spec.target())
			if err := appendChaos(cfg.log, r.rec); err != nil {
				return err
			}
			open = slices.Delete(open, i, i+1)
		}
		if next == len(events) && len(open) == 0 {
			logf("all %d event(s) played", len(events))
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (cfg chaosConfig) compose(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, cfg.composeCmd[0], append(slices.Clone(cfg.composeCmd[1:]), args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (cfg chaosConfig) beginEvent(ctx context.Context, c ChaosSpec, sc *Scenario) (string, error) {
	switch c.Kind {
	case ChaosVendorMaintenance:
		_, err := cfg.compose(ctx, "pause", c.target())
		return fmt.Sprintf("%s's server is down for maintenance for %s", c.Vendor, time.Duration(c.For)), err
	case ChaosGatewayHostKey:
		return cfg.newGatewayHostKeys(ctx, sc)
	}
	return "", fmt.Errorf("unknown kind %q", c.Kind)
}

func (cfg chaosConfig) endEvent(ctx context.Context, c ChaosSpec) error {
	if c.Kind == ChaosVendorMaintenance {
		_, err := cfg.compose(ctx, "unpause", c.target())
		return err
	}
	return nil
}

// newGatewayHostKeys rebuilds the gateway's host keys: delete them and restart it (SFTPGo makes
// new ones when they are missing), then send each partner the gateway team's notice: the new
// host keys, as a partner would get them by mail or on the phone.
func (cfg chaosConfig) newGatewayHostKeys(ctx context.Context, sc *Scenario) (string, error) {
	if _, err := cfg.compose(ctx, "exec", "-T", "gateway", "sh", "-c", "rm -f /var/lib/sftpgo/id_rsa* /var/lib/sftpgo/id_ecdsa* /var/lib/sftpgo/id_ed25519*"); err != nil {
		return "", err
	}
	if _, err := cfg.compose(ctx, "restart", "gateway"); err != nil {
		return "", err
	}
	if _, err := cfg.compose(ctx, "up", "-d", "--wait", "gateway"); err != nil {
		return "", err
	}
	pubs, err := cfg.compose(ctx, "exec", "-T", "gateway", "sh", "-c", "cat /var/lib/sftpgo/id_*.pub")
	if err != nil {
		return "", err
	}
	var lines []string
	sc2 := bufio.NewScanner(bytes.NewReader(pubs))
	for sc2.Scan() {
		if l := strings.TrimSpace(sc2.Text()); l != "" {
			lines = append(lines, "[gateway]:2022 "+l, "[127.0.0.1]:2400 "+l)
		}
	}
	if len(lines) == 0 {
		return "", errors.New("the gateway has no host keys after the restart")
	}
	notice := []byte(strings.Join(lines, "\n") + "\n")
	for _, p := range sc.Partners {
		dir := filepath.Join(cfg.partnersDir, p.Account)
		tmp := filepath.Join(dir, hostKeyNotice+".tmp")
		if err := os.WriteFile(tmp, notice, 0o644); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, filepath.Join(dir, hostKeyNotice)); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("the gateway came back from a rebuild with new host keys; its team sent %d partner(s) the new keys", len(sc.Partners)), nil
}

// hostKeyNotice is the file in a partner's directory that holds the gateway team's notice of
// new host keys; acceptedHostKeys is the partner's own known_hosts once its people accepted them.
const (
	hostKeyNotice    = "gateway_host_keys.notice"
	acceptedHostKeys = "known_hosts"
)

func appendChaos(path string, rec ChaosRecord) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	b, _ := json.Marshal(rec)
	_, err = f.Write(append(b, '\n'))
	return err
}

// readChaos reads the chaos log: one record per event (the latest line for it wins). A missing
// log is no chaos.
func readChaos(path string) ([]ChaosRecord, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ChaosRecord
	s := bufio.NewScanner(f)
	for s.Scan() {
		var r ChaosRecord
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			continue
		}
		if i := slices.IndexFunc(out, func(o ChaosRecord) bool {
			return o.Kind == r.Kind && o.Target == r.Target && o.From.Equal(r.From)
		}); i >= 0 {
			out[i] = r
			continue
		}
		out = append(out, r)
	}
	return out, s.Err()
}
