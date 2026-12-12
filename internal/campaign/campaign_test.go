package campaign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/telemetry"
)

const day = 24 * time.Hour

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func policy() Policy {
	return Policy{Quiet: 8 * day, Notice: 7 * day, RemindAfter: 3 * day, EscalateAfter: 7 * day, StuckAfter: 21 * day,
		Verify: day, MinRSABits: 3072, AllowedTypes: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSA}, Contact: "ops@partner.example", SFTPAddr: "mft.example:22"}
}

// sim is an in-memory world: one partner account, its ticket, its keys and its log telemetry.
// It carries out Step's actions the way Engine does.
type sim struct {
	t         *testing.T
	now       time.Time
	r         Rotation
	ticket    desk.Ticket
	keys      []string // authorized lines on the account
	registry  map[string]sftpgo.KeyRecord
	use       map[string]telemetry.KeyUse
	failures  int
	banned    bool
	actions   []Action // everything ever done
	elsewhere map[string]bool
	pol       Policy
}

func newSim(t *testing.T, account string, oldKeys ...string) *sim {
	s := &sim{t: t, now: t0, keys: oldKeys, registry: map[string]sftpgo.KeyRecord{}, use: map[string]telemetry.KeyUse{}, elsewhere: map[string]bool{}, pol: policy()}
	s.ticket = desk.Ticket{ID: "TKT-0001", Account: account, Ref: "R1", Comments: []desk.Comment{{At: t0, Author: desk.UserEDT, Action: desk.ActionRequestKey}}}
	s.r = Rotation{ID: "R1", Gateway: "gw", Account: account, TicketID: "TKT-0001", State: AwaitingKey, Started: t0, Since: t0, WaitingSince: t0}
	for _, l := range oldKeys {
		s.registry[fp(t, l)] = sftpgo.KeyRecord{Added: t0.Add(-400 * day), Ref: "CHG-OLD"}
	}
	return s
}

func (s *sim) view() View {
	var ks []sftpgo.Key
	for _, l := range s.keys {
		ks = append(ks, sftpgo.User{PublicKeys: []string{l}}.Keys()...)
	}
	return View{Now: s.now, Ticket: s.ticket, Keys: ks, Registry: s.registry, KeysElsewhere: s.elsewhere,
		Use:       func(f string) (telemetry.KeyUse, bool) { u, ok := s.use[f]; return u, ok },
		Coverage:  telemetry.Coverage{Start: t0.Add(-day), To: s.now, Known: true},
		FailScore: s.failures, Banned: s.banned, FailIPs: []string{"172.30.0.23"}, Policy: s.pol}
}

// step runs Step and carries out its actions; it returns the actions of this step.
func (s *sim) step() []Action {
	s.t.Helper()
	r, acts := Step(s.r, s.view())
	s.apply(acts)
	s.r = r
	return acts
}

func (s *sim) apply(acts []Action) {
	for _, a := range acts {
		switch a.Kind {
		case DoComment:
			if !AlreadySaid(s.ticket, a.Comment.Action) {
				s.ticket.Comments = append(s.ticket.Comments, desk.Comment{At: s.now, Author: desk.UserEDT, Action: a.Comment.Action, Body: a.Comment.Body})
			}
		case DoAddKey:
			f := fp(s.t, a.Line)
			if !s.has(f) {
				s.keys = append(s.keys, a.Line)
			}
			s.registry[f] = a.Record
		case DoRemoveKey:
			var keep []string
			for _, l := range s.keys {
				if fp(s.t, l) != a.Fingerprint {
					keep = append(keep, l)
				}
			}
			s.keys = keep
		}
		s.actions = append(s.actions, a)
	}
}

func (s *sim) has(f string) bool {
	for _, l := range s.keys {
		if fp(s.t, l) == f {
			return true
		}
	}
	return false
}

func (s *sim) partner(action, body, key string) {
	s.ticket.Comments = append(s.ticket.Comments, desk.Comment{At: s.now, Author: desk.PartnerUser(s.ticket.Account), Action: action, Body: body, PublicKey: key})
}

func (s *sim) human(body string) {
	s.ticket.Comments = append(s.ticket.Comments, desk.Comment{At: s.now, Author: desk.UserEDT, Action: desk.ActionAnswer, Body: body})
}

// login records a login with a key at the current time.
func (s *sim) login(line string) {
	f := fp(s.t, line)
	u := s.use[f]
	if u.Logins > 0 && s.now.Sub(u.LastUsed) > u.MaxGap {
		u.MaxGap = s.now.Sub(u.LastUsed)
	}
	if u.Logins == 0 {
		u.FirstUsed = s.now
	}
	u.Logins++
	u.LastUsed, u.LastIP, u.Account, u.Fingerprint = s.now, "172.30.0.23", s.ticket.Account, f
	s.use[f] = u
}

func (s *sim) last() desk.Comment { return s.ticket.Last() }

// run advances time by d in steps of every, calling each(now) before each step.
func (s *sim) run(d, every time.Duration, each func()) {
	end := s.now.Add(d)
	for s.now.Before(end) {
		s.now = s.now.Add(every)
		if each != nil {
			each()
		}
		s.step()
	}
}

func (s *sim) removed() []string {
	var out []string
	for _, a := range s.actions {
		if a.Kind == DoRemoveKey {
			out = append(out, a.Fingerprint)
		}
	}
	return out
}

func edKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	p, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) + " " + comment
}

func rsaKey(t *testing.T, bits int, comment string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ssh.NewPublicKey(&k.PublicKey)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) + " " + comment
}

func fp(t *testing.T, line string) string {
	t.Helper()
	f, err := fingerprint(line)
	if err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return f
}

// Borealis: asks whether the request is genuine (keyrot waits for a person, sending no
// reminders meanwhile), sends RSA-2048, then ed25519, switches, and the old key goes after the
// notice period once it is provably unused.
func TestBorealis(t *testing.T) {
	old := rsaKey(t, 2048, "borealis-prod-2023")
	s := newSim(t, "borealis", old)
	s.pol.Notice = 14 * day // the bank's change calendar (inventory notice_days)
	s.login(old)
	s.step()
	s.now = s.now.Add(day)
	s.partner(desk.ActionQuestion, "Is this request genuine?", "")
	s.run(10*day, 6*time.Hour, func() { s.login(old) })
	if NeedsHuman(s.ticket) != true || s.r.Reminded || s.r.Escalated || len(s.ticket.Comments) != 2 {
		t.Fatalf("keyrot must wait for a person and not chase: %+v / %d comments", s.r, len(s.ticket.Comments))
	}
	if !strings.HasPrefix(s.r.Note, "NEEDS_HUMAN") {
		t.Fatalf("note %q", s.r.Note)
	}
	s.human("Confirmed by phone with your support line.")
	s.step()
	if NeedsHuman(s.ticket) || !s.r.WaitingSince.Equal(s.now) {
		t.Fatal("the answer did not hand the turn back to the partner")
	}

	s.now = s.now.Add(day)
	s.partner(desk.ActionPublicKey, "", rsaKey(t, 2048, "borealis-2026"))
	s.step()
	if s.last().Action != desk.ActionKeyRejected || !strings.Contains(s.last().Body, "RSA-2048 is below our minimum of RSA-3072") || len(s.keys) != 1 {
		t.Fatalf("weak key: %+v keys=%d", s.last(), len(s.keys))
	}
	s.now = s.now.Add(day)
	newKey := edKey(t, "borealis-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	s.step()
	if s.r.State != AwaitingSwitch || len(s.keys) != 2 || s.last().Action != desk.ActionKeyInstalled {
		t.Fatalf("install: %s keys=%d last=%s", s.r.State, len(s.keys), s.last().Action)
	}
	if rec := s.registry[fp(t, newKey)]; !rec.Added.Equal(s.now) || rec.Ref != "R1" {
		t.Fatalf("registry %+v", rec)
	}
	if s.r.OldKeys[0].Record == nil || s.r.OldKeys[0].Record.Ref != "CHG-OLD" {
		t.Fatal("old key's registry record not kept for rollback")
	}
	// Two days later their change board switches the server.
	s.run(2*day, 6*time.Hour, func() { s.login(old) })
	switched := s.now
	s.run(day, 6*time.Hour, func() { s.login(newKey) })
	if s.r.State != RemovalScheduled || s.last().Action != desk.ActionRemovalNotice {
		t.Fatalf("after switch: %s %s", s.r.State, s.last().Action)
	}
	s.run(13*day, 6*time.Hour, func() { s.login(newKey) })
	if len(s.removed()) != 0 {
		t.Fatal("removed during the notice period")
	}
	s.run(2*day, 6*time.Hour, func() { s.login(newKey) })
	if got := s.removed(); len(got) != 1 || got[0] != fp(t, old) {
		t.Fatalf("removed %v", got)
	}
	if s.now.Sub(switched) < 8*day {
		t.Fatal("removed before the quiet window")
	}
	s.run(2*day, 6*time.Hour, func() { s.login(newKey) })
	if s.r.State != Done || s.last().Action != desk.ActionClose {
		t.Fatalf("end: %s %s (%s)", s.r.State, s.last().Action, s.r.Note)
	}
}

// Delta: a key pasted with a line break; then the forgotten weekly batch server. The batch
// key must not be removed while it is in use, and needs three times its weekly rhythm of silence
// after the partner fixes it.
func TestDeltaForgottenBatchServer(t *testing.T) {
	shipments, legacy := rsaKey(t, 4096, "delta-sftp-2026"), rsaKey(t, 2048, "delta-legacy-batch")
	s := newSim(t, "delta", shipments, legacy)
	s.login(shipments)
	s.login(legacy) // day 0 batch run
	s.step()
	s.now = s.now.Add(day)
	good := edKey(t, "delta-2026")
	mangled := good[:40] + "\n" + good[40:]
	s.partner(desk.ActionPublicKey, "", mangled)
	s.step()
	if s.last().Action != desk.ActionKeyRejected || !strings.Contains(s.last().Body, "split over 2 lines") {
		t.Fatalf("mangled key: %+v", s.last())
	}
	s.partner(desk.ActionPublicKey, "", good)
	s.step()
	if len(s.r.OldKeys) != 2 {
		t.Fatalf("old keys %d", len(s.r.OldKeys))
	}
	newStart := s.now
	batch := func() {
		s.login(good) // shipments every 4h on the new key
		if s.now.Sub(t0)%(7*day) < 4*time.Hour && s.now.Sub(t0) < 15*day {
			s.login(legacy) // the forgotten server: weekly, until fixed
		}
	}
	// Run 30 days; the partner fixes the batch server one day after being told.
	var told time.Time
	end := newStart.Add(40 * day)
	for s.now.Before(end) {
		s.now = s.now.Add(4 * time.Hour)
		if told.IsZero() {
			batch()
		} else {
			s.login(good)
		}
		s.step()
		if told.IsZero() && s.last().Action == desk.ActionOldKeyInUse {
			told = s.now
			if !strings.Contains(s.last().Body, "delta-legacy-batch") {
				t.Fatalf("evidence missing: %s", s.last().Body)
			}
		}
		if !told.IsZero() && s.now.Sub(told) == day {
			s.partner(desk.ActionSwitched, "Found it - an old batch server", "")
		}
		for _, f := range s.removed() {
			if f == fp(t, legacy) {
				u := s.use[f]
				if s.now.Sub(u.LastUsed) < 3*u.MaxGap || u.MaxGap < 6*day {
					t.Fatalf("legacy key removed %v after its last use (rhythm %v)", s.now.Sub(u.LastUsed), u.MaxGap)
				}
			}
		}
	}
	if told.IsZero() {
		t.Fatal("never told the partner the batch server still uses the old key")
	}
	if n := countActions(s.ticket, desk.ActionOldKeyInUse); n != 1 {
		t.Errorf("told %d times, want once (the partner fixed it)", n)
	}
	if got := s.removed(); len(got) != 2 || got[0] != fp(t, shipments) {
		t.Fatalf("removed %v: want the shipments key first (unused), then the batch key", got)
	}
	if s.r.State != Done {
		t.Fatalf("state %s (%s)", s.r.State, s.r.Note)
	}
}

func countActions(tk desk.Ticket, action string) int {
	n := 0
	for _, c := range tk.Comments {
		if c.Action == action {
			n++
		}
	}
	return n
}

// Echo: never answers until escalated.
func TestEchoSilentUntilEscalated(t *testing.T) {
	s := newSim(t, "echo", edKey(t, "echo@freight-gw"))
	s.run(3*day-time.Hour, time.Hour, nil)
	if s.r.Reminded {
		t.Fatal("reminded early")
	}
	s.run(time.Hour, time.Hour, nil)
	if s.last().Action != desk.ActionReminder {
		t.Fatalf("no reminder at 3 days: %s", s.last().Action)
	}
	s.run(4*day, time.Hour, nil)
	if s.last().Action != desk.ActionEscalation || !strings.Contains(s.last().Body, "ops@partner.example") {
		t.Fatalf("no escalation at 7 days: %+v", s.last())
	}
	s.run(14*day, time.Hour, nil)
	if !s.r.Stuck || !strings.HasPrefix(s.r.Note, "STUCK") {
		t.Fatalf("not stuck at 21 days: %+v", s.r)
	}
	if countActions(s.ticket, desk.ActionReminder) != 1 || countActions(s.ticket, desk.ActionEscalation) != 1 {
		t.Fatal("chased more than once per stage")
	}
	s.partner(desk.ActionPublicKey, "", edKey(t, "echo-2026"))
	s.step()
	if s.r.State != AwaitingSwitch || s.r.Stuck || s.r.Reminded {
		t.Fatalf("answer did not unstick: %+v", s.r)
	}
}

// A crash after the side effects but before saving: the same step runs again from the old
// rotation. Nothing may happen twice.
func TestReplayAfterCrash(t *testing.T) {
	old := edKey(t, "cobalt-mft01")
	s := newSim(t, "cobalt", old)
	s.now = s.now.Add(2 * time.Hour)
	newKey := edKey(t, "cobalt-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	saved := s.r
	s.step() // installs + comments
	comments := len(s.ticket.Comments)
	s.r = saved // crash: the rotation was never saved
	acts := s.step()
	if s.r.State != AwaitingSwitch {
		t.Fatalf("replay: %s (%s) - our own installed key was rejected as a duplicate?", s.r.State, s.last().Body)
	}
	if len(s.ticket.Comments) != comments || len(s.keys) != 2 {
		t.Fatalf("replay duplicated something: %d comments (was %d), %d keys; actions %+v", len(s.ticket.Comments), comments, len(s.keys), acts)
	}
}

func TestRejectsReusedKeys(t *testing.T) {
	old := edKey(t, "fjord-prod")
	s := newSim(t, "fjord", old)
	s.partner(desk.ActionPublicKey, "", old)
	s.step()
	if !strings.Contains(s.last().Body, "already on your account") {
		t.Fatalf("same key: %s", s.last().Body)
	}
	other := edKey(t, "someone-else")
	s.elsewhere[fp(t, other)] = true
	s.partner(desk.ActionPublicKey, "", other)
	s.step()
	if !strings.Contains(s.last().Body, "another account") || strings.Contains(s.last().Body, "someone-else") {
		t.Fatalf("key of another account: %s", s.last().Body)
	}
	if s.r.State != AwaitingKey || len(s.keys) != 1 {
		t.Fatal("a reused key was installed")
	}
}

// Failures from the partner's IP after removal: the old keys come back exactly as they were.
func TestRollbackOnLoginFailures(t *testing.T) {
	old := edKey(t, "cobalt-mft01")
	s := newSim(t, "cobalt", old)
	s.login(old)
	newKey := edKey(t, "cobalt-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	s.step()
	for i := 0; i < 80 && s.r.State != Verifying; i++ {
		s.run(6*time.Hour, 6*time.Hour, func() { s.login(newKey) })
	}
	if s.r.State != Verifying {
		t.Fatalf("state %s (%s)", s.r.State, s.r.Note)
	}
	s.failures = 3
	s.now = s.now.Add(time.Hour)
	s.step()
	if s.r.State != RolledBack || !s.has(fp(t, old)) || s.registry[fp(t, old)].Ref != "CHG-OLD" {
		t.Fatalf("rollback: %s, old key back %v, record %+v", s.r.State, s.has(fp(t, old)), s.registry[fp(t, old)])
	}
	before := len(s.actions)
	s.run(day, time.Hour, nil)
	if len(s.actions) != before {
		t.Fatal("keyrot kept acting after handing over to a person")
	}
}

// Defender score before removal: wait, do not remove.
func TestNoRemovalWhilePartnerIsFailing(t *testing.T) {
	old := edKey(t, "cobalt-mft01")
	s := newSim(t, "cobalt", old)
	s.login(old)
	newKey := edKey(t, "cobalt-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	s.step()
	s.failures = 2
	s.run(12*day, 6*time.Hour, func() { s.login(newKey) })
	if len(s.removed()) != 0 || !strings.Contains(s.r.Note, "failed logins") {
		t.Fatalf("removed while the partner was failing: %v (%s)", s.removed(), s.r.Note)
	}
}

// TestNoRemovalWhilePartnerIsDark: the partner switched, then nothing of theirs got through
// for ten days (our gateway's host key changed, say). The old key's silence in those days is
// no evidence: keyrot waits until the partner logs in again.
func TestNoRemovalWhilePartnerIsDark(t *testing.T) {
	old := edKey(t, "delta-mft01")
	s := newSim(t, "delta", old)
	s.login(old)
	newKey := edKey(t, "delta-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	s.step()
	s.run(3*day, 6*time.Hour, func() { s.login(newKey) })
	s.run(10*day, 6*time.Hour, nil) // dark
	if len(s.removed()) != 0 || !strings.Contains(s.r.Note, "gone quiet") {
		t.Fatalf("removed while the partner was dark: %v (%s)", s.removed(), s.r.Note)
	}
	s.run(2*day, 6*time.Hour, func() { s.login(newKey) })
	if len(s.removed()) != 1 {
		t.Fatalf("not removed after the partner came back: %v (%s)", s.removed(), s.r.Note)
	}
}

// A partner that switched everything: its old key still counts as in use until the quiet window
// has passed (the notice period is shorter), but nothing uses it, so there is nobody to chase.
// (Found in a live run: keyrot told Cobalt a server still used the old key; none did.)
func TestNoFalseAlarmWhileWaitingOutTheQuietWindow(t *testing.T) {
	old := edKey(t, "cobalt-mft01")
	s := newSim(t, "cobalt", old)
	s.login(old)
	newKey := edKey(t, "cobalt-2026")
	s.partner(desk.ActionPublicKey, "", newKey)
	s.step()
	s.run(12*day, 2*time.Hour, func() { s.login(newKey) })
	if n := countActions(s.ticket, desk.ActionOldKeyInUse); n != 0 {
		t.Fatalf("told the partner %d time(s) that an old key is in use; it was not used since the switch", n)
	}
	if s.r.State != Done {
		t.Fatalf("state %s (%s)", s.r.State, s.r.Note)
	}
}

func TestWaitingOn(t *testing.T) {
	t0 := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	h := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Hour) }
	for _, c := range []struct {
		name  string
		r     Rotation
		who   string
		since time.Time
	}{
		{"waiting for a key", Rotation{State: AwaitingKey, WaitingSince: h(1)}, OnPartner, h(1)},
		{"partner asked a question", Rotation{State: AwaitingKey, WaitingSince: h(1), PartnerSpoke: h(5), Note: needsHuman + ": ..."}, OnUs, h(5)},
		{"waiting for the switch", Rotation{State: AwaitingSwitch, WaitingSince: h(8)}, OnPartner, h(8)},
		{"notice and quiet window", Rotation{State: RemovalScheduled, Since: h(10), WaitingSince: h(10)}, OnPlan, h(10)},
		{"told a server still uses the old key", Rotation{State: RemovalScheduled, Since: h(10), InUseNoticed: h(20), PartnerSpoke: h(12)}, OnPartner, h(20)},
		{"partner says it fixed it", Rotation{State: RemovalScheduled, Since: h(10), InUseNoticed: h(20), PartnerSpoke: h(22)}, OnPlan, h(22)},
		{"watching after removal", Rotation{State: Verifying, Since: h(30)}, OnPlan, h(30)},
		{"rolled back: a person takes over", Rotation{State: RolledBack, Since: h(31)}, OnUs, h(31)},
		{"done", Rotation{State: Done, Since: h(40)}, "", time.Time{}},
	} {
		who, since := c.r.WaitingOn()
		if who != c.who || !since.Equal(c.since) {
			t.Errorf("%s: %q since %v, want %q since %v", c.name, who, since, c.who, c.since)
		}
	}
}

// Fjord in a live run: it said "switched" on day 6.9 of AwaitingSwitch, before its key showed up
// in the log, and keyrot escalated "silent 7 days" a quarter of an hour later. A partner that just
// spoke is not silent.
func TestNoEscalationRightAfterThePartnerSpoke(t *testing.T) {
	s := newSim(t, "fjord", edKey(t, "fjord-prod"))
	s.now = s.now.Add(time.Hour)
	s.partner(desk.ActionPublicKey, "", edKey(t, "fjord-2026"))
	s.step()
	if s.r.State != AwaitingSwitch {
		t.Fatalf("state %s", s.r.State)
	}
	s.run(7*day-2*time.Hour, time.Hour, nil) // reminded on day 3, nothing else yet
	if countActions(s.ticket, desk.ActionReminder) != 1 || countActions(s.ticket, desk.ActionEscalation) != 0 {
		t.Fatalf("chasing before day 7: %d reminder(s), %d escalation(s)", countActions(s.ticket, desk.ActionReminder), countActions(s.ticket, desk.ActionEscalation))
	}
	s.partner(desk.ActionSwitched, "Done: we now log in with the new key.", "")
	s.run(2*day, time.Hour, nil) // past day 7 since the install; the key is still not in the log
	if n := countActions(s.ticket, desk.ActionEscalation); n != 0 {
		t.Fatalf("escalated a partner that said 'switched' %v ago", s.now.Sub(s.ticket.Comments[len(s.ticket.Comments)-1].At))
	}
	// Still no login with the new key 3 days after "switched": remind again, from that comment.
	s.run(day+time.Hour, time.Hour, nil)
	if countActions(s.ticket, desk.ActionReminder) != 2 || s.last().Action != desk.ActionReminder {
		t.Fatalf("no second reminder 3 days after 'switched': last %+v", s.last())
	}
}
