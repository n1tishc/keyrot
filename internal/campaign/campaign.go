// Package campaign rotates the keys partners use to log in to our gateway (the inbound side).
//
// The partner owns its key pair, so keyrot cannot rotate anything by itself. It runs the
// conversation: it asks for a new public key by ticket, checks what arrives, adds it NEXT TO the
// old key, waits until the gateway's own logs show the partner's servers using it, gives notice,
// removes the old key only once it is PROVABLY unused, then watches for login failures and puts
// the old key back if any appear.
//
//	AWAITING_KEY --valid key--> AWAITING_SWITCH --new key seen in logs--> REMOVAL_SCHEDULED
//	     ^  |  bad key: key_rejected                                          | notice over, every old
//	     +--+                                                                 v key unused, no failures
//	                         ROLLED_BACK <--login failures-- VERIFYING --quiet--> DONE
//
// Step is pure: given a rotation and what the world looks like now (the ticket, the account's
// keys, the login telemetry, the gateway's defender), it returns the next rotation and the
// actions to carry out. Engine does the I/O. Every action is safe to repeat, so a crash between
// an action and saving the rotation only replays it.
package campaign

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/telemetry"
)

// State of one partner's rotation.
type State string

const (
	AwaitingKey      State = "AWAITING_KEY"      // ticket sent; waiting for the partner's new public key
	AwaitingSwitch   State = "AWAITING_SWITCH"   // new key installed next to the old; waiting to see it used
	RemovalScheduled State = "REMOVAL_SCHEDULED" // new key in use; notice given; old keys go once provably unused
	Verifying        State = "VERIFYING"         // old keys removed; watching for login failures
	Done             State = "DONE"
	RolledBack       State = "ROLLED_BACK" // failures after removal: old keys restored; a human takes over
)

// Active reports whether keyrot still drives the rotation.
func (s State) Active() bool { return s != Done && s != RolledBack }

// Policy is how a campaign behaves. All durations are sim time.
type Policy struct {
	Quiet         time.Duration // an old key must be unseen this long (at least) to be removed
	Notice        time.Duration // removal notice given to the partner before the earliest removal
	RemindAfter   time.Duration // partner silent this long: reminder
	EscalateAfter time.Duration // ...this long: escalation (raises the ticket's priority)
	StuckAfter    time.Duration // ...this long: flagged STUCK for a person
	Verify        time.Duration // after removal, watch this long before closing
	MinRSABits    int
	AllowedTypes  []string // ssh wire types
	Contact       string   // the partner's contact on file (escalations)
	SFTPAddr      string   // where partners connect (tickets)
}

// OldKey is a key the account had when the new one was installed. Its full line and registry
// record are kept so that a rollback restores it exactly.
type OldKey struct {
	Line        string            `json:"line"`
	Fingerprint string            `json:"fingerprint"`
	Comment     string            `json:"comment"`
	Record      *sftpgo.KeyRecord `json:"record,omitempty"`
	Removed     *time.Time        `json:"removed,omitempty"`
	Verdict     telemetry.Verdict `json:"verdict,omitempty"` // latest judgement, for status
	Why         string            `json:"why,omitempty"`
}

// Event is one line of a rotation's history.
type Event struct {
	At    time.Time `json:"at"`
	State State     `json:"state"`
	Msg   string    `json:"msg"`
}

// Rotation is one partner account's key change. All times are sim time.
type Rotation struct {
	ID       string `json:"id"` // also the ticket's ref
	Gateway  string `json:"gateway"`
	Account  string `json:"account"`
	Partner  string `json:"partner"`
	TicketID string `json:"ticket"`
	Reason   string `json:"reason"`

	State   State     `json:"state"`
	Started time.Time `json:"started"`
	Since   time.Time `json:"since"` // in the current state since

	// The partner's turn: since when, and what was done about its silence.
	WaitingSince time.Time `json:"waiting_since"`
	Reminded     bool      `json:"reminded,omitempty"`
	Escalated    bool      `json:"escalated,omitempty"`
	Stuck        bool      `json:"stuck,omitempty"`

	Seen         int       `json:"seen"`                    // ticket comments already read
	PartnerSpoke time.Time `json:"partner_spoke,omitempty"` // the partner's latest comment
	NewKey       string    `json:"new_key,omitempty"`
	NewFP        string    `json:"new_fingerprint,omitempty"`
	Installed    time.Time `json:"installed,omitempty"`
	SwitchSeen   time.Time `json:"switch_seen,omitempty"`
	RemoveAfter  time.Time `json:"remove_after,omitempty"`
	InUseNoticed time.Time `json:"in_use_noticed,omitempty"`
	OldKeys      []OldKey  `json:"old_keys,omitempty"`
	RemovedAt    time.Time `json:"removed_at,omitempty"`
	Note         string    `json:"note,omitempty"` // what it is waiting for, right now
	Events       []Event   `json:"events,omitempty"`
}

const needsHuman = "NEEDS_HUMAN"

// Waiting-on parties (see Rotation.WaitingOn).
const (
	OnPartner = "partner" // the partner owes us something: a key, a switch, a forgotten server
	OnUs      = "us"      // a person at EDT owes the partner an answer, or must take over
	OnPlan    = "planned" // nobody: the notice period, proving the old keys unused, the watch after removal
)

// WaitingOn says whose move it is in a key change and since when; "" when it is finished.
// Planned waiting is kept apart on purpose: billing the quiet window to either side would hide
// who is actually slow.
func (r Rotation) WaitingOn() (string, time.Time) {
	switch {
	case r.State == RolledBack:
		return OnUs, r.Since
	case !r.State.Active():
		return "", time.Time{}
	case strings.HasPrefix(r.Note, needsHuman):
		return OnUs, r.PartnerSpoke
	case r.State == AwaitingKey || r.State == AwaitingSwitch:
		return OnPartner, r.WaitingSince
	case r.State == RemovalScheduled && !r.InUseNoticed.IsZero() && !r.PartnerSpoke.After(r.InUseNoticed):
		return OnPartner, r.InUseNoticed
	case r.State == RemovalScheduled && !r.InUseNoticed.IsZero():
		return OnPlan, r.PartnerSpoke // it says it fixed the forgotten server: proving that again
	}
	return OnPlan, r.Since
}

// NeedsHuman reports a question from the partner that nobody at EDT has answered yet. keyrot
// never answers a partner's question itself: it is usually "is this request genuine?", and a
// bot vouching for itself is no answer.
func NeedsHuman(t desk.Ticket) bool {
	q := -1
	for i, c := range t.Comments {
		switch {
		case c.Author != desk.UserEDT && c.Action == desk.ActionQuestion:
			q = i
		case c.Author == desk.UserEDT && c.Action == desk.ActionAnswer:
			q = -1
		}
	}
	return q >= 0
}

// AlreadySaid reports whether EDT has already posted action since the partner last spoke. Engine
// checks it before every comment, so replaying a step never says the same thing twice.
func AlreadySaid(t desk.Ticket, action string) bool {
	for i := len(t.Comments) - 1; i >= 0; i-- {
		c := t.Comments[i]
		if c.Author != desk.UserEDT {
			return false
		}
		if c.Action == action {
			return true
		}
	}
	return false
}

// View is the world as the engine saw it just now.
type View struct {
	Now           time.Time
	Ticket        desk.Ticket
	Keys          []sftpgo.Key                // on the account now
	Registry      map[string]sftpgo.KeyRecord // the account's key registry (by fingerprint)
	KeysElsewhere map[string]bool             // fingerprints on OTHER accounts of this gateway
	Use           func(fingerprint string) (telemetry.KeyUse, bool)
	Coverage      telemetry.Coverage
	FailScore     int      // defender score on the partner's allow-listed IPs
	Banned        bool     // ...and whether one of them is banned
	FailIPs       []string // which IPs
	Policy        Policy
}

// ActionKind is what Engine must do.
type ActionKind string

const (
	DoComment   ActionKind = "comment"
	DoAddKey    ActionKind = "add_key"
	DoRemoveKey ActionKind = "remove_key"
)

// Action is one side effect. Each is safe to repeat: comments are skipped when the same action
// is already the EDT's latest word on the ticket; AddKey is idempotent; RemoveKey of a key that
// is already gone is a no-op.
type Action struct {
	Kind        ActionKind       `json:"kind"`
	Comment     desk.NewComment  `json:"comment,omitzero"`
	Line        string           `json:"line,omitempty"`
	Record      sftpgo.KeyRecord `json:"record,omitzero"`
	Fingerprint string           `json:"fingerprint,omitempty"`
}

// Step advances a rotation by one look at the world.
func Step(r Rotation, v View) (Rotation, []Action) {
	r.OldKeys = slices.Clone(r.OldKeys)
	r.Events = slices.Clone(r.Events)
	s := &stepper{r: r, v: v}
	s.r.Note = ""
	s.read()
	if s.r.State.Active() {
		s.advance()
	}
	return s.r, s.acts
}

type stepper struct {
	r    Rotation
	v    View
	acts []Action
}

func (s *stepper) event(format string, a ...any) {
	s.r.Events = append(s.r.Events, Event{At: s.v.Now, State: s.r.State, Msg: fmt.Sprintf(format, a...)})
}

func (s *stepper) to(st State, format string, a ...any) {
	s.r.State, s.r.Since = st, s.v.Now
	s.event(format, a...)
}

func (s *stepper) comment(action, body string) {
	s.acts = append(s.acts, Action{Kind: DoComment, Comment: desk.NewComment{Action: action, Body: body}})
}

// handover gives the turn to the partner: the silence clocks restart.
func (s *stepper) handover(at time.Time) {
	s.r.WaitingSince, s.r.Reminded, s.r.Escalated, s.r.Stuck = at, false, false, false
}

// read processes the ticket's new comments, in order.
func (s *stepper) read() {
	cs := s.v.Ticket.Comments
	for i := s.r.Seen; i < len(cs); i++ {
		c := cs[i]
		if c.Author == desk.UserEDT {
			if c.Action == desk.ActionAnswer { // a person answered the partner: their turn again
				s.handover(c.At)
				s.event("EDT answered the partner's question")
			}
			continue
		}
		if c.Author != desk.PartnerUser(s.r.Account) {
			continue
		}
		s.r.PartnerSpoke = c.At
		// Whatever it said, the partner is not silent: reminders and escalations count from here.
		// (A live run caught keyrot escalating "silent 7 days" 15 minutes after a "switched".)
		s.handover(c.At)
		switch c.Action {
		case desk.ActionPublicKey:
			s.offered(c)
		case desk.ActionQuestion:
			s.event("partner asks: %s", short(c.Body))
		case desk.ActionSwitched:
			s.event("partner says: %s", short(c.Body))
		}
	}
	s.r.Seen = len(cs)
}

// offered handles a public key from the partner.
func (s *stepper) offered(c desk.Comment) {
	if s.r.State != AwaitingKey {
		if fp, err := fingerprint(c.PublicKey); err != nil || fp != s.r.NewFP {
			s.comment(desk.ActionNote, fmt.Sprintf("We already installed your new key %s for this change and use one new key per change. "+
				"Please keep using it; if it was compromised, tell us and we will start a new change.", s.r.NewFP))
		}
		return
	}
	pub, info, reason := s.validate(c.PublicKey)
	if reason != "" {
		s.event("key rejected: %s", reason)
		s.comment(desk.ActionKeyRejected, reason+"\n\nWhat we accept: "+s.requirements())
		s.handover(s.v.Now)
		return
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if info.Comment != "" {
		line += " " + info.Comment
	}
	s.r.NewKey, s.r.NewFP, s.r.Installed = line, info.Fingerprint, s.v.Now
	s.r.OldKeys = nil
	for _, k := range s.v.Keys {
		if k.ParseError != "" || k.Fingerprint == info.Fingerprint {
			continue
		}
		ok := OldKey{Line: k.Line, Fingerprint: k.Fingerprint, Comment: k.Comment}
		if rec, found := s.v.Registry[k.Fingerprint]; found {
			ok.Record = &rec
		}
		s.r.OldKeys = append(s.r.OldKeys, ok)
	}
	s.acts = append(s.acts, Action{Kind: DoAddKey, Line: line, Record: sftpgo.KeyRecord{Added: s.v.Now, Ref: s.r.ID}})
	s.comment(desk.ActionKeyInstalled, fmt.Sprintf("Your new key %s (%s) is now active on account %q at %s, next to your current key(s). "+
		"Please switch every system that sends us files to the new key.\n\n"+
		"We remove the old key(s) only after our gateway's logs show they are no longer used, and with at least %s notice.",
		info.Fingerprint, keyName(info), s.r.Account, s.v.Policy.SFTPAddr, days(s.v.Policy.Notice)))
	s.handover(s.v.Now)
	s.to(AwaitingSwitch, "installed new key %s (%s) next to %d old key(s)", info.Fingerprint, keyName(info), len(s.r.OldKeys))
}

// validate returns a reason the key is refused, or "".
func (s *stepper) validate(raw string) (ssh.PublicKey, sshx.KeyInfo, string) {
	line := strings.TrimSpace(raw)
	if strings.ContainsAny(line, "\r\n") {
		return nil, sshx.KeyInfo{}, fmt.Sprintf("The key arrived split over %d lines (this happens when a key is pasted into an email). "+
			"We do not repair keys by hand: please attach the .pub file, or paste it as a single line.", strings.Count(line, "\n")+1)
	}
	pub, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, sshx.KeyInfo{}, "This is not a valid OpenSSH public key (" + err.Error() + ")."
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, sshx.KeyInfo{}, "Please send exactly one public key."
	}
	info := sshx.Describe(pub, comment)
	if !slices.Contains(s.v.Policy.AllowedTypes, info.Type) {
		return nil, info, fmt.Sprintf("Key type %s is not accepted.", info.Type)
	}
	if info.Type == ssh.KeyAlgoRSA && info.Bits < s.v.Policy.MinRSABits {
		return nil, info, fmt.Sprintf("RSA-%d is below our minimum of RSA-%d.", info.Bits, s.v.Policy.MinRSABits)
	}
	for _, k := range s.v.Keys {
		if k.Fingerprint != info.Fingerprint {
			continue
		}
		// Ours from an earlier pass (installed, then a crash before the rotation was saved).
		if rec, ok := s.v.Registry[k.Fingerprint]; ok && rec.Ref == s.r.ID {
			return pub, info, ""
		}
		return nil, info, "This key is already on your account. A key change needs a newly generated key pair."
	}
	if s.v.KeysElsewhere[info.Fingerprint] {
		// Which account is not said: that would tell the partner about someone else's setup.
		return nil, info, "This public key is already registered on our gateway for another account. Each account needs its own key pair."
	}
	return pub, info, ""
}

func (s *stepper) requirements() string {
	return fmt.Sprintf("one OpenSSH public key on a single line, newly generated for this change: ssh-ed25519 (preferred), or RSA of at least %d bits.",
		s.v.Policy.MinRSABits)
}

// advance applies the current state's rules.
func (s *stepper) advance() {
	switch s.r.State {
	case AwaitingKey:
		if s.humanTurn() {
			return
		}
		s.nudge("please send us a new public key for account " + s.r.Account + " (" + s.requirements() + ")")
		if s.r.Note == "" {
			s.r.Note = "waiting for the partner's new public key"
		}
	case AwaitingSwitch:
		if u, seen := s.v.Use(s.r.NewFP); seen && !u.LastUsed.Before(s.r.Installed) {
			s.r.SwitchSeen = s.v.Now
			s.r.RemoveAfter = s.v.Now.Add(s.v.Policy.Notice)
			s.comment(desk.ActionRemovalNotice, fmt.Sprintf("Our gateway's logs show your new key in use since %s (from %s). "+
				"We will remove the old key(s) %s on or after %s, once they have not been used for at least %s. "+
				"If any of your systems still uses an old key, switch it before then.",
				u.LastUsed.Format("2006-01-02 15:04"), u.LastIP, s.oldList(), s.r.RemoveAfter.Format("Mon 2 Jan 2006"), days(s.v.Policy.Quiet)))
			s.handover(s.v.Now)
			s.to(RemovalScheduled, "new key seen in the gateway log (%s from %s); removal no earlier than %s",
				u.LastUsed.Format("2006-01-02 15:04"), u.LastIP, s.r.RemoveAfter.Format("2006-01-02"))
			return
		}
		if s.humanTurn() {
			return
		}
		s.nudge("please switch your systems to the new key " + s.r.NewFP)
		if s.r.Note == "" {
			s.r.Note = "new key installed; not yet seen in the gateway log"
		}
	case RemovalScheduled:
		s.removal()
	case Verifying:
		s.verify()
	}
}

func (s *stepper) humanTurn() bool {
	if NeedsHuman(s.v.Ticket) {
		s.r.Note = needsHuman + ": the partner asked a question (keyrot campaign reply)"
		return true
	}
	return false
}

// nudge deals with a silent partner: reminder, then escalation, then STUCK for a person.
func (s *stepper) nudge(what string) {
	p, w, now := s.v.Policy, s.r.WaitingSince, s.v.Now
	silent := days(now.Sub(w))
	if !s.r.Reminded && now.Sub(w) >= p.RemindAfter {
		s.r.Reminded = true
		s.comment(desk.ActionReminder, fmt.Sprintf("Reminder: %s. No reply since %s.", what, w.Format("Mon 2 Jan")))
		s.event("reminded the partner (silent %s)", silent)
	}
	if !s.r.Escalated && now.Sub(w) >= p.EscalateAfter {
		s.r.Escalated = true
		s.comment(desk.ActionEscalation, fmt.Sprintf("Escalation: %s. No reply since %s. Escalated to %s.", what, w.Format("Mon 2 Jan"), orDash(p.Contact)))
		s.event("escalated (silent %s)", silent)
	}
	if !s.r.Stuck && now.Sub(w) >= p.StuckAfter {
		s.r.Stuck = true
		s.event("STUCK: partner silent %s after escalation; needs a person", silent)
	}
	if s.r.Stuck {
		s.r.Note = "STUCK on partner: silent " + silent
	}
}

func (s *stepper) removal() {
	now := s.v.Now
	if now.Before(s.r.RemoveAfter) {
		s.r.Note = "notice period: earliest removal " + s.r.RemoveAfter.Format("2006-01-02 15:04")
		return
	}
	var inUse, unknown, unused []int
	for i := range s.r.OldKeys {
		k := &s.r.OldKeys[i]
		if k.Removed != nil {
			continue
		}
		u, seen := s.v.Use(k.Fingerprint)
		k.Verdict, k.Why = telemetry.Judge(u, seen, s.v.Coverage, now, s.v.Policy.Quiet)
		switch k.Verdict {
		case telemetry.InUse:
			inUse = append(inUse, i)
		case telemetry.Unknown:
			unknown = append(unknown, i)
		default:
			unused = append(unused, i)
		}
	}
	if len(inUse) > 0 {
		s.oldStillInUse(inUse)
	}
	if len(unused) > 0 {
		if s.v.FailScore > 0 || s.v.Banned {
			s.r.Note = fmt.Sprintf("not removing: failed logins from the partner's IP %v (defender score %d)", s.v.FailIPs, s.v.FailScore)
			return
		}
		if dark, why := s.partnerDark(); dark {
			s.r.Note = "not removing: " + why
			return
		}
		for _, i := range unused {
			k := &s.r.OldKeys[i]
			t := now
			k.Removed = &t
			s.acts = append(s.acts, Action{Kind: DoRemoveKey, Fingerprint: k.Fingerprint})
			s.event("removed old key %s %q: %s", k.Fingerprint, k.Comment, k.Why)
		}
	}
	if len(inUse) == 0 && len(unknown) == 0 {
		s.r.RemovedAt = now
		s.comment(desk.ActionOldKeyRemoved, fmt.Sprintf("We removed the old key(s) %s. Your account now accepts only your new key %s. "+
			"If any transfer fails, tell us at once.", s.oldList(), s.r.NewFP))
		s.to(Verifying, "all old keys removed; watching for login failures for %s", days(s.v.Policy.Verify))
		return
	}
	if s.r.Note == "" {
		var why []string
		for _, i := range append(inUse, unknown...) {
			k := s.r.OldKeys[i]
			why = append(why, fmt.Sprintf("%s %s: %s", k.Comment, k.Verdict, k.Why))
		}
		s.r.Note = "old key(s) kept: " + strings.Join(why, "; ")
	}
}

// DarkFloor is the shortest silence of a partner's NEW key that counts as the partner being
// dark (when its own rhythm is faster).
const DarkFloor = 24 * time.Hour

// partnerDark reports whether the partner has stopped logging in altogether: its new key is
// silent for longer than three of its own longest gaps (at least DarkFloor). An old key's
// silence is evidence only while the partner is otherwise logging in: when nothing gets through
// (a network outage, a changed host key, their servers down), every key is silent, and a server
// still on the old key would fail the day the partner comes back.
func (s *stepper) partnerDark() (bool, string) {
	u, seen := s.v.Use(s.r.NewFP)
	if !seen {
		return false, ""
	}
	asOf := s.v.Now
	if s.v.Coverage.Known && s.v.Coverage.To.Before(asOf) {
		asOf = s.v.Coverage.To
	}
	w := telemetry.QuietWindow(u, DarkFloor)
	if quiet := asOf.Sub(u.LastUsed); quiet > w {
		return true, fmt.Sprintf("the partner itself has gone quiet: no login with its new key since %s (%s); "+
			"an old key's silence proves nothing while nothing gets through", u.LastUsed.Format("2006-01-02 15:04"), days(quiet))
	}
	return false, ""
}

// oldStillInUse handles old keys still in use after the notice period. A key last used before
// the switch was seen is only waiting out its quiet window: nobody to chase. A key used AFTER
// the switch means a system of theirs was missed: tell the partner once, with the evidence; nudge only while the key keeps being used; tell again only if the
// partner says it fixed it and the key shows up anyway. A key that stopped being used still
// counts as in use until its quiet window has passed, and that is no reason to chase anyone.
func (s *stepper) oldStillInUse(idx []int) {
	var last time.Time
	var lines []string
	for _, i := range idx {
		k := s.r.OldKeys[i]
		u, _ := s.v.Use(k.Fingerprint)
		if u.LastUsed.After(last) {
			last = u.LastUsed
		}
		lines = append(lines, fmt.Sprintf("- %s %q: last login %s from %s", k.Fingerprint, k.Comment, u.LastUsed.Format("2006-01-02 15:04"), u.LastIP))
	}
	if !last.After(s.r.SwitchSeen) {
		// Not used since the partner switched: it only has not been silent long enough yet.
		// Nothing to tell the partner; the window runs out by itself.
		return
	}
	claimedFixed := s.r.PartnerSpoke.After(s.r.InUseNoticed) && last.After(s.r.PartnerSpoke)
	switch {
	case s.r.InUseNoticed.IsZero() || claimedFixed:
		s.r.InUseNoticed = s.v.Now
		s.comment(desk.ActionOldKeyInUse, "Our gateway's logs show a system of yours still logging in with an old key:\n"+
			strings.Join(lines, "\n")+"\n\nWe will not remove a key that is in use. Please switch that system to your new key "+s.r.NewFP+".")
		s.handover(s.v.Now)
		s.event("old key still in use (%d key(s)): told the partner, with the evidence", len(idx))
	case last.After(s.r.InUseNoticed) && !s.r.PartnerSpoke.After(s.r.InUseNoticed) && !s.humanTurn():
		s.nudge("a system of yours still logs in with an old key (last login " + last.Format("2006-01-02 15:04") + ")")
	}
}

func (s *stepper) verify() {
	if s.v.FailScore > 0 || s.v.Banned {
		for _, k := range s.r.OldKeys {
			rec := sftpgo.KeyRecord{Added: s.v.Now, Ref: s.r.ID + " rollback"}
			if k.Record != nil {
				rec = *k.Record
			}
			s.acts = append(s.acts, Action{Kind: DoAddKey, Line: k.Line, Record: rec})
		}
		ban := ""
		if s.v.Banned {
			ban = " Your IP is also blocked by our gateway's brute-force protection; one of our engineers will lift that."
		}
		s.comment(desk.ActionNote, fmt.Sprintf("We see failed logins from your IP %v since we removed the old key(s), so we have put them back: "+
			"both old and new keys work again.%s Please check which key each of your systems uses, then tell us.", s.v.FailIPs, ban))
		s.to(RolledBack, "ROLLED BACK: login failures from %v (defender score %d, banned %v); old keys restored; a person takes over",
			s.v.FailIPs, s.v.FailScore, s.v.Banned)
		return
	}
	if s.v.Now.Sub(s.r.RemovedAt) < s.v.Policy.Verify {
		s.r.Note = "verifying: no login failures so far"
		return
	}
	u, seen := s.v.Use(s.r.NewFP)
	if !seen || !u.LastUsed.After(s.r.RemovedAt) {
		s.r.Note = "verifying: no login with the new key since the removal yet"
		return
	}
	s.comment(desk.ActionClose, fmt.Sprintf("Key change complete: your account accepts only %s, and your systems have used it without failures since %s. Thank you.",
		s.r.NewFP, s.r.RemovedAt.Format("Mon 2 Jan")))
	s.to(Done, "done: new key in use, no failures for %s after removal", days(s.v.Policy.Verify))
}

func (s *stepper) oldList() string {
	var out []string
	for _, k := range s.r.OldKeys {
		out = append(out, fmt.Sprintf("%s (%s)", k.Fingerprint, orDash(k.Comment)))
	}
	if len(out) == 0 {
		return "(none)"
	}
	return strings.Join(out, ", ")
}

func fingerprint(line string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(pub), nil
}

func keyName(i sshx.KeyInfo) string {
	switch i.Type {
	case ssh.KeyAlgoED25519:
		return "ed25519"
	case ssh.KeyAlgoRSA:
		return fmt.Sprintf("RSA-%d", i.Bits)
	}
	return i.Type
}

func days(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%.0f days", d.Hours()/24)
	}
	return d.Round(time.Minute).String()
}

func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 90 {
		return s[:87] + "..."
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
