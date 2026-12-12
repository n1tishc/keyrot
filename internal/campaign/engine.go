package campaign

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
	"github.com/n1tishc/keyrot/internal/telemetry"
)

const schema = `
CREATE TABLE IF NOT EXISTS rotations (
  id      TEXT PRIMARY KEY,
  gateway TEXT NOT NULL,
  account TEXT NOT NULL,
  state   TEXT NOT NULL,
  data    TEXT NOT NULL,
  updated TEXT NOT NULL
);
-- one key change at a time per partner account
CREATE UNIQUE INDEX IF NOT EXISTS rotations_one_active ON rotations (gateway, account)
  WHERE state NOT IN ('DONE', 'ROLLED_BACK');
CREATE TABLE IF NOT EXISTS campaign_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_lease (
  id     INTEGER PRIMARY KEY CHECK (id = 1),
  holder TEXT NOT NULL,
  until  TEXT NOT NULL   -- real time
);`

// GatewayAPI is what the engine needs from the gateway's admin API (sftpgo.Client).
type GatewayAPI interface {
	ListUsers(ctx context.Context) ([]sftpgo.User, error)
	GetUser(ctx context.Context, name string) (sftpgo.User, error)
	AddKey(ctx context.Context, name, line string, rec sftpgo.KeyRecord) error
	RemoveKey(ctx context.Context, name, fingerprint string) error
	DefenderHosts(ctx context.Context) ([]sftpgo.DefenderHost, error)
}

// Desk is the ticket desk, as EDT (desk.Client).
type Desk interface {
	List(ctx context.Context, f desk.Filter) ([]desk.Ticket, error)
	Get(ctx context.Context, id string) (desk.Ticket, error)
	Create(ctx context.Context, nt desk.NewTicket) (desk.Ticket, error)
	Comment(ctx context.Context, id string, nc desk.NewComment) (desk.Ticket, error)
}

// Target is one gateway a campaign runs on.
type Target struct {
	Name    string
	API     GatewayAPI
	Desk    Desk
	LogPath string                      // the gateway's login log ("" = no telemetry: nothing is ever removed)
	Policy  func(account string) Policy // per partner (notice days, contact)
	Partner func(account string) (name string, ok bool)
}

// Engine runs campaigns: it gathers the world, calls Step, and carries out the actions.
type Engine struct {
	db            *sql.DB
	tel           *telemetry.DB
	clock         *simclock.Clock
	targets       map[string]Target
	vendorTargets map[string]VendorTarget
	out           io.Writer
	holder        string
}

// NewEngine opens the campaign tables in keyrot's state database. It refuses to work on
// rotations that were started on a different clock (a reset world): their tickets, keys and
// telemetry belong to a world that no longer exists.
func NewEngine(ctx context.Context, db *sql.DB, clock *simclock.Clock, targets []Target, out io.Writer) (*Engine, error) {
	if _, err := db.ExecContext(ctx, schema+outboundSchema); err != nil {
		return nil, fmt.Errorf("campaign schema: %w", err)
	}
	tel, err := telemetry.Open(db)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	e := &Engine{db: db, tel: tel, clock: clock, targets: map[string]Target{}, vendorTargets: map[string]VendorTarget{}, out: out, holder: fmt.Sprintf("%s/%d", host, os.Getpid())}
	for _, t := range targets {
		e.targets[t.Name] = t
	}
	return e, e.checkClock(ctx)
}

type clockStamp struct {
	RealEpoch time.Time `json:"real_epoch"`
	SimEpoch  time.Time `json:"sim_epoch"`
	Scale     float64   `json:"scale"`
}

func (e *Engine) checkClock(ctx context.Context) error {
	want := clockStamp{e.clock.RealEpoch.UTC(), e.clock.SimEpoch.UTC(), e.clock.Scale}
	if !e.clock.Simulated() {
		return nil // real time: nothing to pin
	}
	var raw string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM campaign_meta WHERE key='clock'`).Scan(&raw)
	if err == nil {
		var got clockStamp
		if json.Unmarshal([]byte(raw), &got) == nil && got.RealEpoch.Equal(want.RealEpoch) && got.SimEpoch.Equal(want.SimEpoch) && got.Scale == want.Scale {
			return nil
		}
		active, err := e.Rotations(ctx, false)
		if err != nil {
			return err
		}
		out, err := e.OutRotations(ctx, false)
		if err != nil {
			return err
		}
		if n := len(active) + len(out); n > 0 {
			return fmt.Errorf("the world's clock changed (it was reset) but %d key change(s) from the previous run are still open; "+
				"their tickets and keys no longer exist. Remove keyrot's state directory to start over", n)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	b, _ := json.Marshal(want)
	_, err = e.db.ExecContext(ctx, `INSERT INTO campaign_meta (key, value) VALUES ('clock', ?) ON CONFLICT (key) DO UPDATE SET value=excluded.value`, string(b))
	return err
}

// Lease makes this process the only one driving campaigns for ttl (real time). Two reconcilers
// would both see "key not yet installed" and both act.
func (e *Engine) Lease(ctx context.Context, ttl time.Duration) error {
	now := time.Now().UTC()
	res, err := e.db.ExecContext(ctx, `INSERT INTO campaign_lease (id, holder, until) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET holder=excluded.holder, until=excluded.until
		WHERE campaign_lease.holder = excluded.holder OR campaign_lease.until < ?`,
		e.holder, now.Add(ttl).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var holder, until string
		_ = e.db.QueryRowContext(ctx, `SELECT holder, until FROM campaign_lease WHERE id=1`).Scan(&holder, &until)
		return fmt.Errorf("another keyrot (%s) is running campaigns until %s", holder, until)
	}
	return nil
}

// Release gives the lease up.
func (e *Engine) Release(ctx context.Context) {
	_, _ = e.db.ExecContext(ctx, `DELETE FROM campaign_lease WHERE holder=?`, e.holder)
}

// Rotations lists rotations, newest first; only active ones unless all.
func (e *Engine) Rotations(ctx context.Context, all bool) ([]Rotation, error) {
	q := `SELECT data FROM rotations`
	if !all {
		q += ` WHERE state NOT IN ('DONE', 'ROLLED_BACK')`
	}
	rows, err := e.db.QueryContext(ctx, q+` ORDER BY gateway, account, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rotation
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var r Rotation
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *Engine) exists(ctx context.Context, id string) (bool, error) {
	var n int
	err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rotations WHERE id=?`, id).Scan(&n)
	return n > 0, err
}

func (e *Engine) save(ctx context.Context, r Rotation) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = e.db.ExecContext(ctx, `INSERT INTO rotations (id, gateway, account, state, data, updated) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET state=excluded.state, data=excluded.data, updated=excluded.updated`,
		r.ID, r.Gateway, r.Account, string(r.State), string(b), e.clock.Now().Format(time.RFC3339Nano))
	return err
}

// Start opens a key change for each account: a ticket asking the partner for a new key.
func (e *Engine) Start(ctx context.Context, gateway string, accounts []string, reason map[string]string) ([]Rotation, error) {
	t, ok := e.targets[gateway]
	if !ok {
		return nil, fmt.Errorf("gateway %q is not configured for campaigns", gateway)
	}
	active, err := e.Rotations(ctx, false)
	if err != nil {
		return nil, err
	}
	now := e.clock.Now()
	var out []Rotation
	for _, acct := range accounts {
		if slices.ContainsFunc(active, func(r Rotation) bool { return r.Gateway == gateway && r.Account == acct }) {
			e.logf(now, gateway, acct, "already has an open key change; skipped")
			continue
		}
		partner, ok := t.Partner(acct)
		if !ok {
			return out, fmt.Errorf("%s/%s: not a partner account in the inventory", gateway, acct)
		}
		pol := t.Policy(acct)
		r := Rotation{ID: fmt.Sprintf("ROT-%s-%s", acct, now.Format("20060102-1504")), Gateway: gateway, Account: acct, Partner: partner,
			Reason: reason[acct], State: AwaitingKey, Started: now, Since: now, WaitingSince: now}
		// A previous Start may have opened the ticket and crashed before saving: adopt it.
		open, err := t.Desk.List(ctx, desk.Filter{Account: acct, OpenOnly: true})
		if err != nil {
			return out, fmt.Errorf("desk: %w", err)
		}
		// Only a ticket no rotation owns: a rolled-back change keeps its ticket open for a person,
		// and must not be taken over (its history would be overwritten and its key replayed).
		for _, tk := range open {
			if tk.Kind != desk.KindKeyRotation || !strings.HasPrefix(tk.Ref, "ROT-"+acct+"-") {
				continue
			}
			owned, err := e.exists(ctx, tk.Ref)
			if err != nil {
				return out, err
			}
			if !owned {
				r.ID, r.TicketID = tk.Ref, tk.ID
			}
		}
		if owned, err := e.exists(ctx, r.ID); err != nil || owned {
			if err == nil {
				err = fmt.Errorf("%s/%s: rotation %s already exists; try again in a minute", gateway, acct, r.ID)
			}
			return out, err
		}
		if r.TicketID == "" {
			why := ""
			if r.Reason != "" {
				why = "Why now: " + r.Reason + ".\n\n"
			}
			tk, err := t.Desk.Create(ctx, desk.NewTicket{Account: acct, Kind: desk.KindKeyRotation, Ref: r.ID,
				Subject: fmt.Sprintf("SFTP key change for account %s", acct), Action: desk.ActionRequestKey,
				Body: fmt.Sprintf("We are changing the SSH key your systems use to log in to our gateway (%s, account %q).\n\n%s"+
					"Please generate a new key pair and send us the PUBLIC key only: %s\n\n"+
					"Your current key keeps working until our logs show your systems have switched; we give at least %s notice before removing it.",
					pol.SFTPAddr, acct, why, (&stepper{v: View{Policy: pol}}).requirements(), days(pol.Notice))})
			if err != nil {
				return out, fmt.Errorf("desk: %w", err)
			}
			r.TicketID = tk.ID
		}
		r.Events = []Event{{At: now, State: AwaitingKey, Msg: fmt.Sprintf("started (%s); asked %s for a new key in %s", orDash(r.Reason), partner, r.TicketID)}}
		if err := e.save(ctx, r); err != nil {
			return out, err
		}
		e.logf(now, gateway, acct, "%s", r.Events[0].Msg)
		out = append(out, r)
	}
	return out, nil
}

// Reconcile looks at the world once and moves every open key change forward: partners' keys on
// our gateways (inbound), then ours on vendors' servers (outbound).
func (e *Engine) Reconcile(ctx context.Context) error {
	active, err := e.Rotations(ctx, false)
	if err != nil {
		return err
	}
	errs := []error{e.reconcileOut(ctx)}
	for _, name := range sortedKeys(e.targets) {
		t := e.targets[name]
		var mine []Rotation
		for _, r := range active {
			if r.Gateway == name {
				mine = append(mine, r)
			}
		}
		if t.LogPath != "" {
			if _, err := e.tel.Ingest(ctx, name, t.LogPath, e.clock); err != nil {
				errs = append(errs, fmt.Errorf("%s: login log: %w", name, err))
				continue // without fresh telemetry nothing may be judged
			}
		}
		if len(mine) == 0 {
			continue
		}
		users, err := t.API.ListUsers(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		hosts, err := t.API.DefenderHosts(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: defender: %w", name, err))
			continue
		}
		cov, err := e.tel.Coverage(ctx, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if t.LogPath == "" {
			cov = telemetry.Coverage{}
		}
		for _, r := range mine {
			if err := e.reconcileOne(ctx, t, r, users, hosts, cov); err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", name, r.Account, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) reconcileOne(ctx context.Context, t Target, r Rotation, users []sftpgo.User, hosts []sftpgo.DefenderHost, cov telemetry.Coverage) error {
	tk, err := t.Desk.Get(ctx, r.TicketID)
	if err != nil {
		return fmt.Errorf("ticket %s: %w", r.TicketID, err)
	}
	if tk.Account != r.Account || tk.Ref != r.ID {
		return fmt.Errorf("ticket %s is not this rotation's (account %q ref %q): was the desk reset? Not acting", tk.ID, tk.Account, tk.Ref)
	}
	var user *sftpgo.User
	elsewhere := map[string]bool{}
	for i := range users {
		if users[i].Username == r.Account {
			user = &users[i]
			continue
		}
		for _, k := range users[i].Keys() {
			if k.ParseError == "" {
				elsewhere[k.Fingerprint] = true
			}
		}
	}
	if user == nil {
		return fmt.Errorf("account is gone from the gateway; not acting")
	}
	reg, _ := user.Registry()
	acct := []sftpgo.Account{{AllowedIP: user.AllowedIP}}
	sftpgo.AttachDefender(acct, hosts)
	var ips []string
	for _, h := range acct[0].Defender {
		ips = append(ips, h.IP)
	}
	var useErr error
	v := View{Now: e.clock.Now(), Ticket: tk, Keys: user.Keys(), Registry: reg, KeysElsewhere: elsewhere, Coverage: cov,
		FailScore: acct[0].DefenderScore(), Banned: acct[0].Banned(), FailIPs: ips, Policy: t.Policy(r.Account),
		Use: func(fp string) (telemetry.KeyUse, bool) {
			u, ok, err := e.tel.Use(ctx, t.Name, r.Account, fp)
			if err != nil && useErr == nil {
				useErr = err
			}
			return u, ok
		}}
	next, acts := Step(r, v)
	if useErr != nil {
		return useErr
	}
	for _, a := range acts {
		if err := e.do(ctx, t, r.Account, &tk, a); err != nil {
			return fmt.Errorf("%s: %w (will retry)", a.Kind, err)
		}
	}
	if err := e.save(ctx, next); err != nil {
		return err
	}
	for _, ev := range next.Events[len(r.Events):] {
		e.logf(ev.At, t.Name, r.Account, "%s", ev.Msg)
	}
	return nil
}

// do carries out one action, safely when repeated.
func (e *Engine) do(ctx context.Context, t Target, account string, tk *desk.Ticket, a Action) error {
	switch a.Kind {
	case DoComment:
		if AlreadySaid(*tk, a.Comment.Action) {
			return nil
		}
		updated, err := t.Desk.Comment(ctx, tk.ID, a.Comment)
		if err != nil {
			return err
		}
		*tk = updated
		return nil
	case DoAddKey:
		return t.API.AddKey(ctx, account, a.Line, a.Record)
	case DoRemoveKey:
		u, err := t.API.GetUser(ctx, account)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(u.Keys(), func(k sftpgo.Key) bool { return k.Fingerprint == a.Fingerprint }) {
			return nil // already gone (a replay)
		}
		return t.API.RemoveKey(ctx, account, a.Fingerprint)
	}
	return fmt.Errorf("unknown action %q", a.Kind)
}

// Reply posts a person's answer to the partner's question on an open rotation's ticket.
func (e *Engine) Reply(ctx context.Context, gateway, account, body string) (string, error) {
	t, ok := e.targets[gateway]
	if !ok {
		return "", fmt.Errorf("gateway %q is not configured for campaigns", gateway)
	}
	active, err := e.Rotations(ctx, false)
	if err != nil {
		return "", err
	}
	for _, r := range active {
		if r.Gateway == gateway && r.Account == account {
			_, err := t.Desk.Comment(ctx, r.TicketID, desk.NewComment{Action: desk.ActionAnswer, Body: body})
			return r.TicketID, err
		}
	}
	return "", fmt.Errorf("%s/%s has no open key change", gateway, account)
}

func (e *Engine) logf(at time.Time, gw, acct, format string, a ...any) {
	if e.out == nil {
		return
	}
	fmt.Fprintf(e.out, "[sim %s] %s/%s: %s\n", at.Format("2006-01-02 Mon 15:04"), gw, acct, fmt.Sprintf(format, a...))
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
