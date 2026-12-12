package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// A vendor bot: one vendor's support team. It answers our key-change tickets in its own office
// hours and changes the keys on our account through ITS OWN server's admin API, which only it
// can reach (its admin password lives in world/.vendors/<name>/). It reads our public key from
// the ticket and nowhere else.

type vendorConfig struct {
	vendor   Vendor
	seed     uint64
	dir      string // world/.vendors/<name>: admin.password, state.json
	adminURL string
	desk     *desk.Client
	clock    *simclock.Clock
	out      io.Writer
	tick     time.Duration
}

type vendorState struct {
	Handled  map[string]int    `json:"handled"` // ticket -> last comment id seen
	Pending  []vendorWork      `json:"pending"`
	Silent   map[string]bool   `json:"silent"`
	Promised map[string]string `json:"promised"` // ticket -> fingerprint they said they would remove (and did not)
	Draws    uint64            `json:"draws"`
}

type vendorWork struct {
	Ticket string    `json:"ticket"`
	Do     string    `json:"do"` // add | remove | promise
	Key    string    `json:"key,omitempty"`
	FP     string    `json:"fp,omitempty"`
	Due    time.Time `json:"due"`
}

type vendorBot struct {
	cfg vendorConfig
	st  vendorState
	rng *mrand.Rand
}

func newVendorBot(cfg vendorConfig) (*vendorBot, error) {
	b := &vendorBot{cfg: cfg, st: vendorState{Handled: map[string]int{}, Silent: map[string]bool{}, Promised: map[string]string{}}}
	data, err := os.ReadFile(b.statePath())
	if err == nil {
		if err := json.Unmarshal(data, &b.st); err != nil {
			return nil, fmt.Errorf("vendor %s state: %w", cfg.vendor.Name, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if b.st.Promised == nil {
		b.st.Promised = map[string]string{}
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte("vendor:" + cfg.vendor.Name))
	b.rng = mrand.New(mrand.NewPCG(cfg.seed, h.Sum64()))
	for i := uint64(0); i < b.st.Draws; i++ {
		b.rng.Uint64()
	}
	return b, nil
}

func (b *vendorBot) statePath() string { return filepath.Join(b.cfg.dir, "state.json") }

func (b *vendorBot) save() error {
	data, err := json.MarshalIndent(b.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.statePath())
}

func (b *vendorBot) chance(p float64) bool {
	if p <= 0 {
		return false
	}
	b.st.Draws++
	return b.rng.Float64() < p
}

func (b *vendorBot) draw(s Spread) time.Duration { b.st.Draws++; return s.Draw(b.rng) }

func (b *vendorBot) logf(format string, a ...any) {
	fmt.Fprintf(b.cfg.out, "[sim %s] vendor %s: %s\n", b.cfg.clock.Now().Format("2006-01-02 Mon 15:04"), b.cfg.vendor.Name, fmt.Sprintf(format, a...))
}

func (b *vendorBot) run(ctx context.Context) error {
	b.logf("support desk open (%s)", b.cfg.vendor.Display)
	for {
		now := b.cfg.clock.Now()
		if err := b.readTickets(ctx, now); err != nil {
			b.logf("desk unreachable: %v", err)
		}
		b.work(ctx, now)
		if err := b.save(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(b.cfg.tick):
		}
	}
}

func (b *vendorBot) readTickets(ctx context.Context, now time.Time) error {
	tickets, err := b.cfg.desk.List(ctx, desk.Filter{OpenOnly: true})
	if err != nil {
		return err
	}
	for _, t := range tickets {
		for _, c := range t.Comments {
			if c.ID <= b.st.Handled[t.ID] {
				continue
			}
			b.st.Handled[t.ID] = c.ID
			if c.Author == desk.UserEDT {
				b.react(t, c, now)
			}
		}
	}
	return nil
}

func (b *vendorBot) schedule(w vendorWork, after time.Duration, now time.Time) {
	w.Due = b.cfg.vendor.workTime(now.Add(after))
	b.st.Pending = append(b.st.Pending, w)
}

func (b *vendorBot) pending(ticket string) bool {
	return slices.ContainsFunc(b.st.Pending, func(w vendorWork) bool { return w.Ticket == ticket })
}

func (b *vendorBot) react(t desk.Ticket, c desk.Comment, now time.Time) {
	v := b.cfg.vendor
	if b.st.Silent[t.ID] && c.Action != desk.ActionEscalation {
		return
	}
	switch c.Action {
	case desk.ActionAddKey:
		if b.chance(v.Behaviors.GoesSilent) {
			b.st.Silent[t.ID] = true
			return
		}
		b.schedule(vendorWork{Ticket: t.ID, Do: "add", Key: c.PublicKey}, b.draw(v.ResponseTime), now)
	case desk.ActionRemoveKey:
		fp := fingerprintIn(c.Body)
		if b.chance(v.Behaviors.RemovesWhenEscalated) {
			b.schedule(vendorWork{Ticket: t.ID, Do: "promise", FP: fp}, b.draw(v.ResponseTime), now)
			return
		}
		b.schedule(vendorWork{Ticket: t.ID, Do: "remove", FP: fp}, b.draw(v.ResponseTime), now)
	case desk.ActionEscalation, desk.ActionReminder:
		if c.Action == desk.ActionEscalation {
			delete(b.st.Silent, t.ID)
			if fp := b.st.Promised[t.ID]; fp != "" {
				b.logf("%s escalated: the promised removal finally happens", t.ID)
				b.schedule(vendorWork{Ticket: t.ID, Do: "remove", FP: fp}, time.Duration(v.ResponseTime.Min), now)
				delete(b.st.Promised, t.ID)
				return
			}
		}
		if !b.pending(t.ID) {
			// Whatever we last asked them for, they pick it up again.
			if last := lastRequest(t); last.Action == desk.ActionAddKey {
				b.schedule(vendorWork{Ticket: t.ID, Do: "add", Key: last.PublicKey}, time.Duration(v.ResponseTime.Min), now)
			}
		}
	}
}

// lastRequest is EDT's latest add_key or remove_key comment.
func lastRequest(t desk.Ticket) desk.Comment {
	for i := len(t.Comments) - 1; i >= 0; i-- {
		c := t.Comments[i]
		if c.Author == desk.UserEDT && (c.Action == desk.ActionAddKey || c.Action == desk.ActionRemoveKey) {
			return c
		}
	}
	return desk.Comment{}
}

// fingerprintIn finds a SHA256:... fingerprint in free text.
func fingerprintIn(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, ".,;:()\"'")
		if strings.HasPrefix(f, "SHA256:") && len(f) > 20 {
			return f
		}
	}
	return ""
}

func (b *vendorBot) work(ctx context.Context, now time.Time) {
	var keep []vendorWork
	for _, w := range b.st.Pending {
		if now.Before(w.Due) {
			keep = append(keep, w)
			continue
		}
		if at := b.cfg.vendor.workTime(now); at.After(now) {
			w.Due = at
			keep = append(keep, w)
			continue
		}
		if err := b.do(ctx, w); err != nil {
			b.logf("%s: %s failed (will retry): %v", w.Ticket, w.Do, err)
			w.Due = now.Add(time.Hour)
			keep = append(keep, w)
		}
	}
	b.st.Pending = keep
}

func (b *vendorBot) do(ctx context.Context, w vendorWork) error {
	v := b.cfg.vendor
	comment := func(nc desk.NewComment) error {
		_, err := b.cfg.desk.Comment(ctx, w.Ticket, nc)
		return err
	}
	switch w.Do {
	case "add":
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(w.Key))
		if err != nil {
			b.logf("%s: cannot read the key we were sent", w.Ticket)
			return comment(desk.NewComment{Action: desk.ActionKeyRejected, Body: "We could not read the public key in your ticket. Please send it again as one line."})
		}
		if why := v.Accepts.refuse(pub); why != "" {
			b.logf("%s: refuses a %s key", w.Ticket, pub.Type())
			return comment(desk.NewComment{Action: desk.ActionKeyRejected, Body: why})
		}
		replace := b.chance(v.Behaviors.ReplacesKey)
		if err := b.changeKeys(func(keys []string) []string {
			if replace {
				return []string{strings.TrimSpace(w.Key)}
			}
			for _, k := range keys {
				if sameKey(k, pub) {
					return keys
				}
			}
			return append(keys, strings.TrimSpace(w.Key))
		}); err != nil {
			return err
		}
		if replace {
			b.logf("%s: installs the new key %s, REPLACING the old one", w.Ticket, ssh.FingerprintSHA256(pub))
		} else {
			b.logf("%s: adds the new key %s next to the old one", w.Ticket, ssh.FingerprintSHA256(pub))
		}
		return comment(desk.NewComment{Action: desk.ActionKeyAdded,
			Body: fmt.Sprintf("Your new key %s is now installed on account %s.", ssh.FingerprintSHA256(pub), v.Account)})
	case "remove":
		removed := false
		if err := b.changeKeys(func(keys []string) []string {
			var out []string
			for _, k := range keys {
				if p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k)); err == nil && ssh.FingerprintSHA256(p) == w.FP {
					removed = true
					continue
				}
				out = append(out, k)
			}
			return out
		}); err != nil {
			return err
		}
		b.logf("%s: removes the old key %s (%v)", w.Ticket, w.FP, removed)
		body := fmt.Sprintf("Removed key %s from account %s.", w.FP, v.Account)
		if !removed {
			body = fmt.Sprintf("Key %s was not on account %s (nothing to remove).", w.FP, v.Account)
		}
		return comment(desk.NewComment{Action: desk.ActionKeyRemoved, Body: body})
	case "promise":
		b.st.Promised[w.Ticket] = w.FP
		b.logf("%s: promises to remove the old key later (and does not)", w.Ticket)
		return comment(desk.NewComment{Action: desk.ActionAck, Body: "Noted: we will remove the old key in our next maintenance window."})
	}
	return fmt.Errorf("unknown work %q", w.Do)
}

// refuse returns why the vendor's own policy refuses a key ("": accepted).
func (a Accepts) refuse(pub ssh.PublicKey) string {
	if len(a.Types) > 0 && !slices.Contains(a.Types, pub.Type()) {
		want := strings.Join(a.Types, " or ")
		if a.MinRSABits > 0 && slices.Contains(a.Types, ssh.KeyAlgoRSA) {
			want = fmt.Sprintf("RSA keys of at least %d bits", a.MinRSABits)
		}
		return fmt.Sprintf("Our security standard accepts only %s for SFTP accounts. We cannot install a %s key. Please send a new public key.", want, pub.Type())
	}
	if a.MinRSABits > 0 && pub.Type() == ssh.KeyAlgoRSA {
		if b := rsaBits(pub); b < a.MinRSABits {
			return fmt.Sprintf("Our security standard requires RSA keys of at least %d bits; yours has %d. Please send a new public key.", a.MinRSABits, b)
		}
	}
	return ""
}

func sameKey(line string, pub ssh.PublicKey) bool {
	p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return err == nil && ssh.FingerprintSHA256(p) == ssh.FingerprintSHA256(pub)
}

// changeKeys does a read-modify-write of our account's public keys on the vendor's own server
// (PUT replaces the whole user, so everything else is kept as read).
func (b *vendorBot) changeKeys(change func([]string) []string) error {
	a, err := b.admin()
	if err != nil {
		return err
	}
	path := "/users/" + url.PathEscape(b.cfg.vendor.Account)
	var u map[string]any
	if _, err := a.do(http.MethodGet, path, nil, &u); err != nil {
		return err
	}
	var keys []string
	if ks, ok := u["public_keys"].([]any); ok {
		for _, k := range ks {
			if s, ok := k.(string); ok {
				keys = append(keys, s)
			}
		}
	}
	u["public_keys"] = change(keys)
	_, err = a.do(http.MethodPut, path, u, nil)
	return err
}

func (b *vendorBot) admin() (*admin, error) {
	pw, err := os.ReadFile(filepath.Join(b.cfg.dir, "admin.password"))
	if err != nil {
		return nil, err
	}
	return login(b.cfg.adminURL, "admin", strings.TrimSpace(string(pw)))
}

// runVendors runs every vendor's bot in one process (they share nothing but the desk).
func runVendors(ctx context.Context, scenarioPath, dir, deskURL, clockFile string, tick time.Duration, out io.Writer) error {
	sc, err := LoadScenario(scenarioPath)
	if err != nil {
		return err
	}
	clock, err := simclock.Load(clockFile)
	if err != nil {
		return err
	}
	errs := make(chan error, len(sc.Vendors))
	for _, v := range sc.Vendors {
		b, err := newVendorBot(vendorConfig{vendor: v, seed: sc.Seed, dir: filepath.Join(dir, v.Name),
			adminURL: fmt.Sprintf("http://vendor-%s:8080", v.Name), desk: desk.NewClient(deskURL, desk.VendorUser(v.Name)),
			clock: clock, out: out, tick: tick})
		if err != nil {
			return err
		}
		go func() { errs <- b.run(ctx) }()
	}
	for range sc.Vendors {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}
