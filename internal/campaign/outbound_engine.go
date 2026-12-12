package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

const outboundSchema = `
CREATE TABLE IF NOT EXISTS outbound (
  id       TEXT PRIMARY KEY,
  endpoint TEXT NOT NULL,
  state    TEXT NOT NULL,
  data     TEXT NOT NULL,
  updated  TEXT NOT NULL
);
-- one change of our key at a time per vendor endpoint (two vendors may know us by the same account)
CREATE UNIQUE INDEX IF NOT EXISTS outbound_one_active ON outbound (endpoint) WHERE state <> 'DONE';
-- every login keyrot made at a vendor. The vendor's brute-force counter is invisible to us: this
-- record (plus our jobs' failures) is all the probe budget has to go on, across key changes.
CREATE TABLE IF NOT EXISTS outbound_probes (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint    TEXT NOT NULL,
  rotation    TEXT NOT NULL,
  at          TEXT NOT NULL,   -- sim time
  kind        TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  error       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS outbound_probes_by_endpoint ON outbound_probes (endpoint, at);`

// VendorProber logs in at a vendor (rotate.SSHProber, through our egress).
type VendorProber interface {
	VerifyTransfer(ctx context.Context, signer ssh.Signer, tag string) (sshx.TransferProof, error)
	VerifyAuth(ctx context.Context, signer ssh.Signer) error
}

// VendorTarget is one vendor-managed endpoint: our account on a vendor's server.
type VendorTarget struct {
	Endpoint    string // also the vendor's name on the desk (tickets' account)
	Vendor      string
	Account     string // our account on the vendor's server
	Desk        Desk
	KeysDir     string // our key store: <KeysDir>/<Endpoint>.current is what our jobs use
	Prober      VendorProber
	TransferLog string // our MFT's outbound transfer log
	Policy      OutPolicy
}

// AddVendors lets the engine change our keys on these vendor endpoints.
func (e *Engine) AddVendors(vs []VendorTarget) {
	for _, v := range vs {
		e.vendorTargets[v.Endpoint] = v
	}
}

func (v VendorTarget) keys(typ string, now func() time.Time) rotate.FileKeys {
	return rotate.FileKeys{KeysDir: v.KeysDir, Endpoint: v.Endpoint, Now: now, Type: typ}
}

// OutRotations lists outbound key changes; only active ones unless all.
func (e *Engine) OutRotations(ctx context.Context, all bool) ([]OutRotation, error) {
	q := `SELECT data FROM outbound`
	if !all {
		q += ` WHERE state <> 'DONE'`
	}
	rows, err := e.db.QueryContext(ctx, q+` ORDER BY endpoint, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutRotation
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var r OutRotation
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *Engine) saveOut(ctx context.Context, r OutRotation) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = e.db.ExecContext(ctx, `INSERT INTO outbound (id, endpoint, state, data, updated) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET state=excluded.state, data=excluded.data, updated=excluded.updated`,
		r.ID, r.Endpoint, string(r.State), string(b), e.clock.Now().Format(time.RFC3339Nano))
	return err
}

// StartOut opens a change of our key on a vendor endpoint. The new key is generated and saved
// BEFORE the ticket is opened, so a crash in between can never leave the vendor installing a
// key we did not keep.
func (e *Engine) StartOut(ctx context.Context, endpoint, reason string) (OutRotation, error) {
	v, ok := e.vendorTargets[endpoint]
	if !ok {
		return OutRotation{}, fmt.Errorf("endpoint %q is not a vendor-managed endpoint with a desk", endpoint)
	}
	active, err := e.OutRotations(ctx, false)
	if err != nil {
		return OutRotation{}, err
	}
	for _, r := range active {
		if r.Endpoint == endpoint {
			return OutRotation{}, fmt.Errorf("%s already has an open key change (%s)", endpoint, r.ID)
		}
	}
	signer, oldPath, err := v.keys("", e.clock.Now).Current()
	if err != nil {
		return OutRotation{}, fmt.Errorf("%s: our current key: %w", endpoint, err)
	}
	now := e.clock.Now()
	r := OutRotation{ID: fmt.Sprintf("OUT-%s-%s", endpoint, now.Format("20060102-1504")), Endpoint: endpoint, Vendor: v.Vendor,
		Account: v.Account, Reason: reason, State: OutAwaitingAdd, Started: now, Since: now, WaitingSince: now,
		OldPath: oldPath, OldFP: ssh.FingerprintSHA256(signer.PublicKey())}
	if err := e.generate(&r, v); err != nil {
		return r, err
	}
	r.Events = []Event{{At: now, State: State(r.State), Msg: fmt.Sprintf("started (%s); generated our new key %s", orDash(reason), r.NewFP)}}
	if err := e.saveOut(ctx, r); err != nil {
		return r, err
	}
	if err := e.ensureTicket(ctx, v, &r); err != nil {
		return r, err
	}
	if err := e.saveOut(ctx, r); err != nil {
		return r, err
	}
	e.logf(now, "vendor", endpoint, "%s; asked %s to add it in %s", r.Events[0].Msg, orDash(v.Vendor), r.TicketID)
	return r, nil
}

// generate makes the new key the rotation asks for (r.KeyType) and records it in r.
func (e *Engine) generate(r *OutRotation, v VendorTarget) error {
	now := e.clock.Now()
	signer, path, err := v.keys(r.KeyType, e.clock.Now).Generate(fmt.Sprintf("keyrot created=%s host=%s ref=%s", now.Format(time.DateOnly), v.Endpoint, r.ID))
	if err != nil {
		return fmt.Errorf("%s: generate: %w", v.Endpoint, err)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		return err
	}
	r.NewPath, r.NewFP, r.NewLine = path, ssh.FingerprintSHA256(signer.PublicKey()), strings.TrimSpace(string(pub))
	return nil
}

// ensureTicket opens the rotation's ticket (with our public key), or adopts the one a crashed
// earlier pass opened for this very rotation.
func (e *Engine) ensureTicket(ctx context.Context, v VendorTarget, r *OutRotation) error {
	if r.TicketID != "" {
		return nil
	}
	open, err := v.Desk.List(ctx, desk.Filter{Account: v.Endpoint, OpenOnly: true})
	if err != nil {
		return fmt.Errorf("desk: %w", err)
	}
	for _, tk := range open {
		if tk.Kind == desk.KindOurKey && tk.Ref == r.ID {
			r.TicketID = tk.ID
			for _, c := range tk.Comments {
				if c.Author == desk.UserEDT && c.Action == desk.ActionAddKey && c.PublicKey == r.NewLine {
					r.AddRequested, r.WaitingSince = c.At, c.At
				}
			}
			return nil
		}
	}
	why := ""
	if r.Reason != "" {
		why = "Why now: " + r.Reason + ".\n\n"
	}
	tk, err := v.Desk.Create(ctx, desk.NewTicket{Account: v.Endpoint, Kind: desk.KindOurKey, Ref: r.ID,
		Subject: fmt.Sprintf("Change of our SFTP key on account %s", v.Account), Action: desk.ActionAddKey, PublicKey: r.NewLine,
		Body: fmt.Sprintf("We are changing the SSH key we use to send you files (account %q).\n\n%s"+
			"Please ADD the public key attached to this ticket (%s) to our account, next to the current key. "+
			"Do not remove the current key yet: our transfers use it until we have switched. "+
			"We will ask you to remove it once your server has accepted the new key in our production transfers.",
			v.Account, why, r.NewFP)})
	if err != nil {
		return fmt.Errorf("desk: %w", err)
	}
	now := e.clock.Now()
	r.TicketID, r.AddRequested, r.WaitingSince = tk.ID, now, now
	return nil
}

// reconcileOut moves every open outbound key change forward.
func (e *Engine) reconcileOut(ctx context.Context) error {
	active, err := e.OutRotations(ctx, false)
	if err != nil {
		return err
	}
	logs := map[string][]outlog.Transfer{}
	var errs []error
	for _, r := range active {
		v, ok := e.vendorTargets[r.Endpoint]
		if !ok {
			continue
		}
		if _, read := logs[v.TransferLog]; !read {
			ts, err := outlog.Read(v.TransferLog)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("%s: transfer log: %w", r.Endpoint, err))
				continue // without our jobs' record, nothing may be judged
			}
			logs[v.TransferLog] = ts
		}
		if err := e.reconcileOutOne(ctx, v, r, logs[v.TransferLog]); err != nil {
			errs = append(errs, fmt.Errorf("vendor/%s: %w", r.Endpoint, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) reconcileOutOne(ctx context.Context, v VendorTarget, r OutRotation, transfers []outlog.Transfer) error {
	// A few passes: a probe's result, or a freshly generated key, is acted on at once.
	for pass := 0; pass < 5; pass++ {
		again := false
		if r.State == OutAwaitingAdd && r.NewPath == "" && r.Halted == "" {
			if err := e.generate(&r, v); err != nil {
				return err
			}
			r.Events = append(r.Events, Event{At: e.clock.Now(), State: State(r.State), Msg: "generated our new key " + r.NewFP})
			e.logf(e.clock.Now(), "vendor", r.Endpoint, "generated our new key %s (%s)", r.NewFP, orDash(r.KeyType))
			if err := e.saveOut(ctx, r); err != nil { // saved before anyone is told about it
				return err
			}
		}
		if err := e.ensureTicket(ctx, v, &r); err != nil {
			return err
		}
		tk, err := v.Desk.Get(ctx, r.TicketID)
		if err != nil {
			return fmt.Errorf("ticket %s: %w", r.TicketID, err)
		}
		if tk.Account != v.Endpoint || tk.Ref != r.ID || tk.Kind != desk.KindOurKey {
			return fmt.Errorf("ticket %s is not this key change's (account %q ref %q): was the desk reset? Not acting", tk.ID, tk.Account, tk.Ref)
		}
		now := e.clock.Now()
		view := OutView{Now: now, Ticket: tk, Policy: v.Policy}
		since := now.Add(-v.Policy.Window)
		for _, t := range transfers {
			if t.Endpoint != v.Endpoint {
				continue
			}
			if !t.SimTime.Before(r.Started) {
				view.Jobs = append(view.Jobs, t)
			}
			// Only failures at authentication count against the budget: they are what the
			// vendor's brute-force protection scores. A job that timed out or found the server
			// down never reached it (a maintenance window must not stop keyrot for a week).
			if !t.OK && t.ErrorKind == sshx.KindAuthFailed && !t.SimTime.Before(since) {
				view.Failures++
			}
		}
		failed, err := e.failedProbes(ctx, v.Endpoint, since)
		if err != nil {
			return err
		}
		view.Failures += failed
		if view.Probes, err = e.unreadProbes(ctx, r); err != nil {
			return err
		}
		next, acts := StepOut(r, view)
		for _, a := range acts {
			if err := e.doOut(ctx, v, &r, &tk, a); err != nil {
				return fmt.Errorf("%s: %w (will retry)", a.Kind, err)
			}
			if a.Kind == OutProbe {
				again = true
			}
		}
		if err := e.saveOut(ctx, next); err != nil {
			return err
		}
		for _, ev := range next.Events[len(r.Events):] {
			e.logf(ev.At, "vendor", r.Endpoint, "%s", ev.Msg)
		}
		r = next
		if r.State == OutAwaitingAdd && r.NewPath == "" && r.Halted == "" {
			again = true
		}
		if !again {
			return nil
		}
	}
	return nil
}

func (e *Engine) failedProbes(ctx context.Context, endpoint string, since time.Time) (int, error) {
	var n int
	err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbound_probes WHERE endpoint=? AND outcome<>? AND at>=?`,
		endpoint, ProbeOK, since.UTC().Format(time.RFC3339Nano)).Scan(&n)
	return n, err
}

func (e *Engine) unreadProbes(ctx context.Context, r OutRotation) ([]ProbeResult, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, at, kind, fingerprint, outcome, error FROM outbound_probes WHERE rotation=? AND id>? ORDER BY id`,
		r.ID, r.ProbesSeen)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProbeResult
	for rows.Next() {
		var p ProbeResult
		var at string
		if err := rows.Scan(&p.ID, &at, &p.Kind, &p.Fingerprint, &p.Outcome, &p.Error); err != nil {
			return nil, err
		}
		p.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// doOut carries out one action. r is the rotation as it was before the step (paths are the same).
func (e *Engine) doOut(ctx context.Context, v VendorTarget, r *OutRotation, tk *desk.Ticket, a OutAction) error {
	keys := v.keys("", e.clock.Now)
	switch a.Kind {
	case OutComment:
		if AlreadySaid(*tk, a.Comment.Action) {
			return nil
		}
		if strings.Contains(a.Comment.Body+a.Comment.PublicKey, "PRIVATE KEY") {
			return errors.New("refusing to post a private key to the desk")
		}
		updated, err := v.Desk.Comment(ctx, tk.ID, a.Comment)
		if err != nil {
			return err
		}
		*tk = updated
		return nil
	case OutPoint:
		if _, err := os.Stat(a.Path); err != nil {
			return fmt.Errorf("not pointing our jobs at a key that is not there: %w", err)
		}
		_, err := keys.Point(a.Path)
		return err
	case OutDiscard:
		if a.Path == "" {
			return nil
		}
		if _, cur, err := keys.Current(); err == nil && cur == a.Path {
			return fmt.Errorf("refusing to delete %s: our jobs use it", a.Path)
		}
		return keys.Discard(a.Path)
	case OutProbe:
		path := r.OldPath
		if a.Probe == ProbeNewTransfer {
			path = r.NewPath
		}
		signer, _, err := sshx.LoadSigner(path)
		if err != nil {
			return err
		}
		if a.Probe == ProbeNewTransfer {
			_, err = v.Prober.VerifyTransfer(ctx, signer, "keyrot-"+r.ID)
		} else {
			err = v.Prober.VerifyAuth(ctx, signer)
		}
		outcome, msg := ProbeOK, ""
		if err != nil {
			outcome, msg = ProbeInconclusive, err.Error()
			if sshx.ErrorKind(err) == sshx.KindAuthFailed {
				outcome = ProbeRejected
			}
		}
		_, err = e.db.ExecContext(ctx, `INSERT INTO outbound_probes (endpoint, rotation, at, kind, fingerprint, outcome, error) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			v.Endpoint, r.ID, e.clock.Now().UTC().Format(time.RFC3339Nano), string(a.Probe), ssh.FingerprintSHA256(signer.PublicKey()), outcome, msg)
		return err
	}
	return fmt.Errorf("unknown action %q", a.Kind)
}

// ResumeOut is a person handing a halted key change back to keyrot, having dealt with the cause
// (asked the vendor to unblock our IP, agreed a key type, fixed the job).
func (e *Engine) ResumeOut(ctx context.Context, endpoint, why string) (OutRotation, error) {
	active, err := e.OutRotations(ctx, false)
	if err != nil {
		return OutRotation{}, err
	}
	for _, r := range active {
		if r.Endpoint != endpoint {
			continue
		}
		if r.Halted == "" {
			return r, fmt.Errorf("%s is not halted", endpoint)
		}
		now := e.clock.Now()
		r.Events = append(r.Events, Event{At: now, State: State(r.State), Msg: fmt.Sprintf("resumed by a person (%s); was halted: %s", orDash(why), r.Halted)})
		r.Halted, r.HaltedAt = "", time.Time{}
		r.Unsure, r.UnsureCount = time.Time{}, 0 // the person has looked: logins may go on
		return r, e.saveOut(ctx, r)
	}
	return OutRotation{}, fmt.Errorf("%s has no open key change", endpoint)
}

// ReplyOut posts a person's answer to the vendor's question.
func (e *Engine) ReplyOut(ctx context.Context, endpoint, body string) (string, error) {
	v, ok := e.vendorTargets[endpoint]
	if !ok {
		return "", fmt.Errorf("endpoint %q is not a vendor-managed endpoint with a desk", endpoint)
	}
	active, err := e.OutRotations(ctx, false)
	if err != nil {
		return "", err
	}
	for _, r := range active {
		if r.Endpoint == endpoint {
			_, err := v.Desk.Comment(ctx, r.TicketID, desk.NewComment{Action: desk.ActionAnswer, Body: body})
			return r.TicketID, err
		}
	}
	return "", fmt.Errorf("%s has no open key change", endpoint)
}
