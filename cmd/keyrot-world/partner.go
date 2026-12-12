package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// A partner bot: one trading partner's systems (servers that send us files on a schedule, each
// with its own private key) and its people (who answer tickets slowly, during office hours, and
// sometimes get things wrong). It runs in its own container, so the gateway sees it at its own IP.

// botConfig wires a bot to the world.
type botConfig struct {
	persona    Persona
	seed       uint64
	dir        string // the partner's directory: private keys, state.json, transfers.jsonl
	gateway    string // host:port of the gateway's SFTP service
	knownHosts string
	desk       *desk.Client
	clock      *simclock.Clock
	out        io.Writer
	tick       time.Duration // real time between loop iterations
}

// botState survives restarts (state.json in the partner's directory).
type botState struct {
	ServerKeys map[string]string    `json:"server_keys"` // server -> key file in use
	NextRun    map[string]time.Time `json:"next_run"`    // server -> next transfer (sim)
	Handled    map[string]int       `json:"handled"`     // ticket -> last comment id seen
	Pending    []pending            `json:"pending"`
	Silent     map[string]bool      `json:"silent"`   // ticket -> ignoring it until escalated
	SentKey    map[string]string    `json:"sent_key"` // ticket -> key file last sent
	SentWeak   map[string]bool      `json:"sent_weak"`
	Draws      uint64               `json:"draws"` // random numbers used so far (replay after restart)
	// HostKeyFixAt: the gateway's host key no longer matches what the partner was given; its
	// people will look at the gateway team's notice then (sim).
	HostKeyFixAt time.Time `json:"host_key_fix_at,omitzero"`
}

// pending is something the partner's people will do at Due (sim).
type pending struct {
	Ticket string    `json:"ticket"`
	Do     string    `json:"do"` // send_key | send_good_key | question | switch | switch_forgotten | ack
	Due    time.Time `json:"due"`
}

// transferRecord is one line of transfers.jsonl: the partner's own view of whether its file got
// through (the scorecard counts these; the gateway only logs successes).
type transferRecord struct {
	SimTime  time.Time `json:"sim_time"`
	RealTime time.Time `json:"real_time"`
	Server   string    `json:"server"`
	Key      string    `json:"key"`
	KeyFP    string    `json:"key_fingerprint"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
}

type bot struct {
	cfg botConfig
	st  botState
	rng *mrand.Rand
	hk  ssh.HostKeyCallback
}

func newBot(cfg botConfig) (*bot, error) {
	kh := cfg.knownHosts
	if _, err := os.Stat(filepath.Join(cfg.dir, acceptedHostKeys)); err == nil {
		kh = filepath.Join(cfg.dir, acceptedHostKeys) // the gateway's host keys changed and the partner accepted the new ones
	}
	hk, err := knownhosts.New(kh)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	b := &bot{cfg: cfg, hk: hk}
	if err := b.load(); err != nil {
		return nil, err
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(cfg.persona.Account))
	b.rng = mrand.New(mrand.NewPCG(cfg.seed, h.Sum64()))
	for i := uint64(0); i < b.st.Draws; i++ { // replay, so a restart continues the same sequence
		b.rng.Uint64()
	}
	return b, nil
}

func (b *bot) statePath() string { return filepath.Join(b.cfg.dir, "state.json") }

func (b *bot) load() error {
	b.st = botState{ServerKeys: map[string]string{}, NextRun: map[string]time.Time{}, Handled: map[string]int{},
		Silent: map[string]bool{}, SentKey: map[string]string{}, SentWeak: map[string]bool{}}
	data, err := os.ReadFile(b.statePath())
	if err == nil {
		if err := json.Unmarshal(data, &b.st); err != nil {
			return fmt.Errorf("state: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, s := range b.cfg.persona.Servers {
		if b.st.ServerKeys[s.Name] == "" {
			b.st.ServerKeys[s.Name] = s.Key
		}
	}
	return nil
}

func (b *bot) save() error {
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

func (b *bot) float() float64 { b.st.Draws++; return b.rng.Float64() }

func (b *bot) chance(p float64) bool { return p > 0 && b.float() < p }

func (b *bot) draw(s Spread) time.Duration {
	b.st.Draws++
	return s.Draw(b.rng)
}

func (b *bot) logf(format string, a ...any) {
	fmt.Fprintf(b.cfg.out, "[sim %s] %s: %s\n", b.cfg.clock.Now().Format("2006-01-02 Mon 15:04"), b.cfg.persona.Account, fmt.Sprintf(format, a...))
}

func (b *bot) run(ctx context.Context) error {
	b.logf("online: %d server(s), source IP %s", len(b.cfg.persona.Servers), b.cfg.persona.IP)
	lastPoll := time.Time{}
	for {
		now := b.cfg.clock.Now()
		b.acceptHostKey(now)
		b.transfers(now)
		if time.Since(lastPoll) >= 2*b.cfg.tick || lastPoll.IsZero() {
			if err := b.readTickets(ctx, now); err != nil {
				b.logf("desk unreachable: %v", err)
			}
			lastPoll = time.Now()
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

// ---------------------------------------------------------------- the partner's systems

func (b *bot) transfers(now time.Time) {
	for _, s := range b.cfg.persona.Servers {
		next := b.st.NextRun[s.Name]
		if now.Before(next) {
			continue
		}
		keyFile := b.st.ServerKeys[s.Name]
		rec := transferRecord{SimTime: now, RealTime: time.Now().UTC(), Server: s.Name, Key: keyFile, OK: true}
		err := b.upload(s.Name, keyFile, &rec)
		if err != nil {
			rec.OK, rec.Error = false, err.Error()
			if hostKeyChanged(err) {
				b.hostKeyChanged(now)
			}
			wait := time.Duration(b.cfg.persona.RetryEvery)
			if wait <= 0 {
				wait = time.Duration(s.Every)
			}
			b.st.NextRun[s.Name] = now.Add(wait)
			b.logf("server %s: transfer FAILED with %s: %v (retry in %s)", s.Name, keyFile, err, wait)
		} else {
			b.st.NextRun[s.Name] = now.Add(time.Duration(s.Every))
		}
		b.record(rec)
	}
}

// hostKeyChanged reports whether err is the gateway presenting a host key other than the one
// the partner pinned (not an unknown host: a known one with a different key).
func hostKeyChanged(err error) bool {
	var ke *knownhosts.KeyError
	return errors.As(err, &ke) && len(ke.Want) > 0
}

// hostKeyChanged: the partner's servers refuse the gateway. Someone notices, and looks at it
// after the partner's usual response time, in its office hours.
func (b *bot) hostKeyChanged(now time.Time) {
	if !b.st.HostKeyFixAt.IsZero() {
		return
	}
	b.st.HostKeyFixAt = b.cfg.persona.workTime(now.Add(b.draw(b.cfg.persona.ResponseTime)))
	b.logf("the gateway's host key does not match the one we were given: our people will look at it %s",
		b.st.HostKeyFixAt.Format("Mon 2 Jan 15:04"))
}

// acceptHostKey: the partner's people check the gateway team's notice (a real partner would
// call to confirm the fingerprint) and put the new host keys in their known_hosts.
func (b *bot) acceptHostKey(now time.Time) {
	if b.st.HostKeyFixAt.IsZero() || now.Before(b.st.HostKeyFixAt) {
		return
	}
	notice := filepath.Join(b.cfg.dir, hostKeyNotice)
	data, err := os.ReadFile(notice)
	if err != nil {
		b.st.HostKeyFixAt = b.cfg.persona.workTime(now.Add(24 * time.Hour))
		b.logf("no notice of new gateway host keys yet; looking again %s", b.st.HostKeyFixAt.Format("Mon 2 Jan 15:04"))
		return
	}
	path := filepath.Join(b.cfg.dir, acceptedHostKeys)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		b.logf("could not save the new host keys: %v", err)
		return
	}
	hk, err := knownhosts.New(path)
	if err != nil {
		b.logf("the notice's host keys do not parse: %v", err)
		return
	}
	b.hk, b.st.HostKeyFixAt = hk, time.Time{}
	b.logf("accepted the gateway's new host keys, from its team's notice")
}

func (b *bot) upload(server, keyFile string, rec *transferRecord) error {
	signer, err := loadSigner(filepath.Join(b.cfg.dir, keyFile))
	if err != nil {
		return err
	}
	rec.KeyFP = ssh.FingerprintSHA256(signer.PublicKey())
	conn, err := ssh.Dial("tcp", b.cfg.gateway, &ssh.ClientConfig{User: b.cfg.persona.Account,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: b.hk, Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		return err
	}
	defer c.Close()
	name := fmt.Sprintf("%s-%s.edi", server, rec.SimTime.Format("20060102T150405"))
	f, err := c.Create(name)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "ISA*00*          *00*          *ZZ*%-15s*ZZ*KEYROTGW       *%s~\n", strings.ToUpper(b.cfg.persona.Account), rec.SimTime.Format("060102*1504"))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (b *bot) record(rec transferRecord) {
	f, err := os.OpenFile(filepath.Join(b.cfg.dir, "transfers.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	line, _ := json.Marshal(rec)
	_, _ = f.Write(append(line, '\n'))
}

// ---------------------------------------------------------------- the partner's people

// readTickets looks at new EDT comments and decides, like a person would, what to do and when.
func (b *bot) readTickets(ctx context.Context, now time.Time) error {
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
			if c.Author != desk.UserEDT {
				continue
			}
			b.react(t, c, now)
		}
	}
	return nil
}

func (b *bot) schedule(ticket, do string, after time.Duration, now time.Time) {
	due := b.cfg.persona.workTime(now.Add(after))
	b.st.Pending = append(b.st.Pending, pending{Ticket: ticket, Do: do, Due: due})
}

func (b *bot) hasPending(ticket string) bool {
	return slices.ContainsFunc(b.st.Pending, func(p pending) bool { return p.Ticket == ticket })
}

func (b *bot) react(t desk.Ticket, c desk.Comment, now time.Time) {
	p := b.cfg.persona
	if b.st.Silent[t.ID] && c.Action != desk.ActionEscalation {
		return // nobody is reading this ticket
	}
	switch c.Action {
	case desk.ActionRequestKey:
		if b.chance(p.Behaviors.GoesSilent) {
			b.st.Silent[t.ID] = true
			return
		}
		if b.chance(p.Behaviors.AsksQuestion) {
			b.schedule(t.ID, "question", b.draw(p.ResponseTime), now)
			return
		}
		b.schedule(t.ID, "send_key", b.draw(p.ResponseTime), now)
	case desk.ActionAnswer:
		if b.st.SentKey[t.ID] == "" && !b.hasPending(t.ID) {
			b.schedule(t.ID, "send_key", b.draw(p.ResponseTime), now)
		}
	case desk.ActionKeyRejected:
		b.schedule(t.ID, "send_good_key", b.draw(p.ResponseTime), now)
	case desk.ActionKeyInstalled:
		b.schedule(t.ID, "switch", b.draw(p.SwitchDelay), now)
	case desk.ActionOldKeyInUse:
		b.schedule(t.ID, "switch_forgotten", b.draw(p.ResponseTime), now)
	case desk.ActionEscalation, desk.ActionReminder:
		if b.st.Silent[t.ID] && c.Action == desk.ActionEscalation {
			delete(b.st.Silent, t.ID)
			b.logf("%s escalated: someone picks it up", t.ID)
		}
		if !b.hasPending(t.ID) && b.st.SentKey[t.ID] == "" {
			b.schedule(t.ID, "send_key", time.Duration(p.ResponseTime.Min), now)
		}
	case desk.ActionRemovalNotice, desk.ActionOldKeyRemoved:
		b.schedule(t.ID, "ack", time.Duration(p.ResponseTime.Min), now)
	}
}

// work carries out whatever is due.
func (b *bot) work(ctx context.Context, now time.Time) {
	var keep []pending
	for _, w := range b.st.Pending {
		if now.Before(w.Due) {
			keep = append(keep, w)
			continue
		}
		if at := b.cfg.persona.workTime(now); at.After(now) { // nobody at work right now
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

func (b *bot) do(ctx context.Context, w pending) error {
	comment := func(nc desk.NewComment) error {
		_, err := b.cfg.desk.Comment(ctx, w.Ticket, nc)
		return err
	}
	switch w.Do {
	case "question":
		b.logf("%s: asks for confirmation first", w.Ticket)
		return comment(desk.NewComment{Action: desk.ActionQuestion,
			Body: "Before we change anything on our side: can you confirm this request is genuine (call our support line, quote the ticket number)?"})
	case "send_key", "send_good_key":
		weak := w.Do == "send_key" && !b.st.SentWeak[w.Ticket] && b.chance(b.cfg.persona.Behaviors.SendsWeakKey)
		file, line, err := b.newKey(weak)
		if err != nil {
			return err
		}
		if weak {
			b.st.SentWeak[w.Ticket] = true
		}
		mangled := w.Do == "send_key" && b.chance(b.cfg.persona.Behaviors.MangledKey)
		if mangled {
			line = mangle(line)
		}
		b.st.SentKey[w.Ticket] = file
		b.logf("%s: sends a new public key (%s%s)", w.Ticket, map[bool]string{true: "RSA-2048", false: "ed25519"}[weak], map[bool]string{true: ", pasted with a line break"}[mangled])
		return comment(desk.NewComment{Action: desk.ActionPublicKey, PublicKey: line,
			Body: "Here is our new public key. Please add it to our account and let us know."})
	case "switch", "switch_forgotten":
		file := b.st.SentKey[w.Ticket]
		if file == "" {
			return comment(desk.NewComment{Action: desk.ActionAck, Body: "We have no new key on file for this ticket - which key do you mean?"})
		}
		var moved []string
		for _, s := range b.cfg.persona.Servers {
			if s.Forgotten && w.Do == "switch" {
				continue
			}
			if b.st.ServerKeys[s.Name] != file {
				b.st.ServerKeys[s.Name] = file
				moved = append(moved, s.Name)
			}
		}
		if w.Do == "switch_forgotten" && len(moved) == 0 {
			// Told a server still uses the old key, but every one already uses the new key.
			b.logf("%s: checked, finds no server on the old key", w.Ticket)
			return comment(desk.NewComment{Action: desk.ActionAck, Body: "We checked: every one of our servers already uses the new key."})
		}
		b.logf("%s: switches %v to the new key", w.Ticket, moved)
		body := "Done: we now log in with the new key."
		if w.Do == "switch_forgotten" {
			body = "Found it - an old batch server still had the previous key. It uses the new key now."
		}
		return comment(desk.NewComment{Action: desk.ActionSwitched, Body: body})
	case "ack":
		return comment(desk.NewComment{Action: desk.ActionAck, Body: "Noted, thanks."})
	}
	return fmt.Errorf("unknown action %q", w.Do)
}

// newKey generates a key pair in the partner's directory (the private key never leaves it).
func (b *bot) newKey(weak bool) (file, pubLine string, err error) {
	now := b.cfg.clock.Now()
	var priv any
	if weak {
		file = "id_rsa2048_" + now.Format("20060102T1504")
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return "", "", err
		}
		priv = k
	} else {
		file = "id_ed25519_" + now.Format("20060102T1504")
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		priv = k
	}
	comment := fmt.Sprintf("%s-%s", b.cfg.persona.Account, now.Format("2006-01"))
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(b.cfg.dir, file), pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", "", err
	}
	return file, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment, nil
}

// mangle does what an email client does to a long line: wraps it in the middle of the key.
func mangle(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 || len(f[1]) < 40 {
		return line
	}
	f[1] = f[1][:len(f[1])/2] + "\n" + f[1][len(f[1])/2:]
	return strings.Join(f, " ")
}
