package campaign

import (
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

const (
	oldFP = "SHA256:oldoldoldoldoldoldoldoldoldoldoldoldoldold"
	newFP = "SHA256:newnewnewnewnewnewnewnewnewnewnewnewnewnew"
)

// outWorld drives StepOut the way Engine does: comments land on the ticket, probes get results.
type outWorld struct {
	t      *testing.T
	r      OutRotation
	v      OutView
	probes int64
	last   []OutAction
}

func newOutWorld(t *testing.T) *outWorld {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	return &outWorld{t: t,
		r: OutRotation{ID: "OUT-corvid-1", Endpoint: "corvid", Vendor: "Corvid", Account: "acme", TicketID: "T-1",
			State: OutAwaitingAdd, Started: start, Since: start, WaitingSince: start,
			OldPath: "/k/corvid/id_old", OldFP: oldFP, NewPath: "/k/corvid/id_new", NewFP: newFP, NewLine: "ssh-ed25519 AAAAnew keyrot"},
		v: OutView{Now: start, Ticket: desk.Ticket{ID: "T-1", Account: "corvid", Kind: desk.KindOurKey, Ref: "OUT-corvid-1"},
			Policy: OutPolicy{RemindAfter: 3 * day, EscalateAfter: 7 * day, StuckAfter: 21 * day, Grace: 24 * time.Hour, RecheckOld: 24 * time.Hour,
				Budget: 2, Window: 5 * day, MinRSABits: 3072, AllowedTypes: []string{"ssh-ed25519", "ssh-rsa"}, Contact: "ops@corvid"}}}
}

func (w *outWorld) step() []OutAction {
	w.t.Helper()
	r, acts := StepOut(w.r, w.v)
	w.r, w.v.Probes, w.last = r, nil, acts
	for _, a := range acts {
		if a.Kind == OutComment && !AlreadySaid(w.v.Ticket, a.Comment.Action) {
			w.v.Ticket.Comments = append(w.v.Ticket.Comments, desk.Comment{ID: len(w.v.Ticket.Comments) + 1, At: w.v.Now,
				Author: desk.UserEDT, Action: a.Comment.Action, Body: a.Comment.Body, PublicKey: a.Comment.PublicKey})
		}
	}
	return acts
}

func (w *outWorld) after(d time.Duration) *outWorld { w.v.Now = w.v.Now.Add(d); return w }

func (w *outWorld) vendor(action, body string) {
	w.v.Ticket.Comments = append(w.v.Ticket.Comments, desk.Comment{ID: len(w.v.Ticket.Comments) + 1, At: w.v.Now,
		Author: desk.VendorUser("corvid"), Action: action, Body: body})
}

// probeResult answers the probe the last step asked for.
func (w *outWorld) probeResult(outcome string) {
	w.t.Helper()
	var k ProbeKind
	for _, a := range w.last {
		if a.Kind == OutProbe {
			k = a.Probe
		}
	}
	if k == "" {
		w.t.Fatalf("no probe was asked for; actions %+v, note %q", w.last, w.r.Note)
	}
	fp := oldFP
	if k == ProbeNewTransfer {
		fp = newFP
	}
	if outcome != ProbeOK {
		w.v.Failures++
	}
	w.probes++
	w.v.Probes = append(w.v.Probes, ProbeResult{ID: w.probes, At: w.v.Now, Kind: k, Fingerprint: fp, Outcome: outcome, Error: "x"})
}

func (w *outWorld) job(fp string, ok bool, kind string) {
	w.v.Jobs = append(w.v.Jobs, outlog.Transfer{SimTime: w.v.Now, Endpoint: "corvid", Fingerprint: fp, OK: ok, ErrorKind: kind})
	if !ok && kind == sshx.KindAuthFailed { // what the engine counts: what the vendor's Defender scores
		w.v.Failures++
	}
}

func has(acts []OutAction, kind OutActionKind, detail string) bool {
	for _, a := range acts {
		if a.Kind == kind && (detail == "" || string(a.Probe) == detail || a.Path == detail || a.Comment.Action == detail) {
			return true
		}
	}
	return false
}

func (w *outWorld) wantState(st OutState) {
	w.t.Helper()
	if w.r.State != st {
		w.t.Fatalf("state %s, want %s (note %q, halted %q)", w.r.State, st, w.r.Note, w.r.Halted)
	}
}

// TestOutboundWellBehavedVendor: add next to, prove, cut over, prove in production, remove, confirm.
func TestOutboundWellBehavedVendor(t *testing.T) {
	w := newOutWorld(t)
	acts := w.step()
	if !has(acts, OutComment, desk.ActionAddKey) || w.v.Ticket.Comments[0].PublicKey != w.r.NewLine {
		t.Fatalf("add_key with our public key not posted: %+v", acts)
	}
	w.after(2*time.Hour).vendor(desk.ActionKeyAdded, "Your new key "+newFP+" is installed.")
	if !has(w.step(), OutProbe, string(ProbeNewTransfer)) {
		t.Fatal("no proof of the new key asked for")
	}
	w.wantState(OutVerifying)
	w.probeResult(ProbeOK)
	if !has(w.step(), OutProbe, string(ProbeOldAuth)) {
		t.Fatal("old key not checked before cutover")
	}
	w.probeResult(ProbeOK)
	if acts := w.step(); !has(acts, OutPoint, w.r.NewPath) || has(acts, OutComment, desk.ActionNote) {
		t.Fatalf("cutover: %+v", acts)
	}
	w.wantState(OutProving)
	w.after(4*time.Hour).job(newFP, true, "")
	w.step()
	w.wantState(OutProving) // grace: keep the fallback a day
	w.after(21 * time.Hour)
	acts = w.step()
	w.wantState(OutAwaitingRemoval)
	var body string
	for _, a := range acts {
		if a.Comment.Action == desk.ActionRemoveKey {
			body = a.Comment.Body
		}
	}
	if i := strings.Index(body, "SHA256:"); i < 0 || !strings.HasPrefix(body[i:], oldFP) || strings.Contains(body, newFP) {
		t.Fatalf("remove_key must name only the OLD key (first fingerprint wins at some vendors): %q", body)
	}
	w.after(3*time.Hour).vendor(desk.ActionKeyRemoved, "Removed key "+oldFP)
	if !has(w.step(), OutProbe, string(ProbeOldAuth)) {
		t.Fatal("removal not confirmed by a login")
	}
	w.probeResult(ProbeRejected)
	acts = w.step()
	w.wantState(OutDone)
	if !has(acts, OutDiscard, w.r.OldPath) || !has(acts, OutComment, desk.ActionClose) {
		t.Fatalf("done: %+v", acts)
	}
	for _, c := range w.v.Ticket.Comments {
		if strings.Contains(c.Body+c.PublicKey, "PRIVATE KEY") {
			t.Fatalf("a private key in a ticket comment: %+v", c)
		}
	}
	if w.v.Failures != 1 {
		t.Fatalf("failed logins at the vendor: %d, want exactly the one that proves removal", w.v.Failures)
	}
}

// TestOutboundVendorReplacesKey: the vendor installs the new key INSTEAD of adding it.
func TestOutboundVendorReplacesKey(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.after(time.Hour).vendor(desk.ActionKeyAdded, "installed")
	w.step()
	w.probeResult(ProbeOK)
	w.step()
	w.probeResult(ProbeRejected) // the old key is gone already
	acts := w.step()
	if !has(acts, OutPoint, w.r.NewPath) || !has(acts, OutComment, desk.ActionNote) {
		t.Fatalf("emergency cutover with a note to the vendor: %+v", acts)
	}
	w.after(time.Hour).job(newFP, true, "")
	acts = w.step()
	w.wantState(OutDone)
	if has(acts, OutComment, desk.ActionRemoveKey) || has(acts, OutProbe, "") {
		t.Fatalf("removal asked for or proven again, though the old key is known gone: %+v", acts)
	}
}

// TestOutboundJobsFailOnOldKey: our jobs prove the old key dead before any probe: cut over at
// once, without a login of our own (the budget may be spent by the failing jobs).
func TestOutboundJobsFailOnOldKey(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.after(time.Hour).job(oldFP, false, sshx.KindAuthFailed)
	w.after(time.Hour).job(oldFP, false, sshx.KindAuthFailed)
	acts := w.step()
	if !has(acts, OutPoint, w.r.NewPath) || has(acts, OutProbe, "") {
		t.Fatalf("want a cutover without probing: %+v", acts)
	}
	if !w.r.Emergency {
		t.Fatal("not marked as an emergency cutover")
	}
	// The new key fails too: both are refused, and that is a person's problem, now.
	w.after(time.Hour).job(newFP, false, sshx.KindAuthFailed)
	w.step()
	if !strings.Contains(w.r.Halted, "DOWN") {
		t.Fatalf("halted %q", w.r.Halted)
	}
}

// TestOutboundNewKeyFailsInProduction: the old key still works, so fall back to it.
func TestOutboundNewKeyFailsInProduction(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.vendor(desk.ActionKeyAdded, "ok")
	w.step()
	w.probeResult(ProbeOK)
	w.step()
	w.probeResult(ProbeOK)
	w.step()
	w.after(time.Hour).job(newFP, false, sshx.KindAuthFailed)
	if acts := w.step(); !has(acts, OutPoint, w.r.OldPath) || w.r.Halted == "" {
		t.Fatalf("want the pointer back on the old key and a halt: %+v", acts)
	}
}

func TestOutboundRSAOnlyVendor(t *testing.T) {
	refusal := "Our security standard accepts only RSA keys of at least 4096 bits for SFTP accounts. We cannot install a ssh-ed25519 key."
	w := newOutWorld(t)
	w.step()
	w.after(time.Hour).vendor(desk.ActionKeyRejected, refusal)
	acts := w.step()
	if !has(acts, OutDiscard, "/k/corvid/id_new") || w.r.KeyType != "rsa-4096" || w.r.NewPath != "" || !w.r.AddRequested.IsZero() {
		t.Fatalf("want the refused key deleted and an RSA-4096 key next: %+v %+v", acts, w.r)
	}
	// The engine generates the RSA key; the next step sends it.
	w.r.NewPath, w.r.NewFP, w.r.NewLine = "/k/corvid/id_rsa", newFP, "ssh-rsa AAAArsa keyrot"
	if acts := w.step(); !has(acts, OutComment, desk.ActionAddKey) {
		t.Fatalf("RSA key not sent: %+v", acts)
	}
	if got := w.v.Ticket.Comments[len(w.v.Ticket.Comments)-1].PublicKey; got != "ssh-rsa AAAArsa keyrot" {
		t.Fatalf("sent %q", got)
	}

	for name, body := range map[string]string{
		"below policy": "We accept only RSA keys of at least 2048 bits.",
		"unreadable":   "We cannot install this key, please call us.",
	} {
		w := newOutWorld(t)
		w.step()
		w.vendor(desk.ActionKeyRejected, body)
		acts := w.step()
		if w.r.Halted == "" || has(acts, OutDiscard, "") {
			t.Errorf("%s: want a halt for a person, nothing generated: %+v", name, acts)
		}
		if who, _ := w.r.WaitingOn(); who != OnUs {
			t.Errorf("%s: waiting on %s", name, who)
		}
	}
}

func TestWantedRSABits(t *testing.T) {
	for body, want := range map[string]int{
		"Our security standard accepts only RSA keys of at least 4096 bits for SFTP accounts.": 4096,
		"Our security standard requires RSA keys of at least 4096 bits; yours has 3072.":       4096,
		"Please send an RSA-3072 key.": 3072,
		"Please send a 4096-bit key.":  0, // no RSA named: a person reads it
		"We only take ed25519.":        0,
	} {
		if got := WantedRSABits(body); got != want {
			t.Errorf("%q: %d, want %d", body, got, want)
		}
	}
}

// TestOutboundVendorNeverRemoves: promises, then silence: reminder, escalation, STUCK.
func TestOutboundVendorNeverRemoves(t *testing.T) {
	w := newOutWorld(t)
	w.r.State, w.r.CutoverAt, w.r.ProductionAt = OutProving, w.v.Now, w.v.Now
	w.r.OldAliveAt = w.v.Now
	w.after(25 * time.Hour).step()
	w.wantState(OutAwaitingRemoval)
	w.after(time.Hour).vendor(desk.ActionAck, "Noted: we will remove the old key in our next maintenance window.")
	w.step()
	if who, _ := w.r.WaitingOn(); who != OnVendor {
		t.Fatalf("waiting on %s", who)
	}
	var said []string
	for i := 0; i < 25; i++ {
		acts := w.after(day).step()
		if has(acts, OutProbe, string(ProbeOldAuth)) {
			w.probeResult(ProbeOK) // still accepted: costs nothing
			acts = append(acts, w.step()...)
		}
		for _, a := range acts {
			if a.Kind == OutComment {
				said = append(said, a.Comment.Action)
			}
		}
	}
	if strings.Join(said, ",") != desk.ActionReminder+","+desk.ActionEscalation || !w.r.Stuck {
		t.Fatalf("said %v, stuck %v", said, w.r.Stuck)
	}
	if w.v.Failures != 0 {
		t.Fatalf("daily checks cost %d failed logins while the key was still accepted", w.v.Failures)
	}
}

func TestOutboundClaimedButNotInstalled(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.vendor(desk.ActionKeyAdded, "done")
	w.step()
	w.probeResult(ProbeRejected)
	acts := w.step()
	w.wantState(OutAwaitingAdd)
	if !has(acts, OutComment, desk.ActionNote) {
		t.Fatalf("vendor not told: %+v", acts)
	}
	w.after(time.Hour).vendor(desk.ActionKeyAdded, "done now")
	w.step()
	w.probeResult(ProbeRejected)
	w.step()
	if w.r.Halted == "" {
		t.Fatal("rejected twice after 'installed': want a person")
	}
}

func TestOutboundProbeBudgetAndBlocks(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.v.Failures = 2 // e.g. two of our jobs failed for another reason this week
	w.vendor(desk.ActionKeyAdded, "done")
	if acts := w.step(); has(acts, OutProbe, "") || !strings.HasPrefix(w.r.Note, "holding") {
		t.Fatalf("probed over budget: %+v (note %q)", acts, w.r.Note)
	}
	w.v.Failures = 0
	w.step()
	w.probeResult(ProbeInconclusive) // handshake cut: what a blocked IP looks like
	w.v.Failures = 0
	if acts := w.step(); has(acts, OutProbe, "") || w.r.Unsure.IsZero() || !strings.Contains(w.r.Note, "waiting for one of our jobs") {
		t.Fatalf("an inconclusive probe must stop keyrot's logins: acts %+v, note %q", acts, w.r.Note)
	}
	// Our own jobs fail too (the IP is blocked): keyrot never tries again, and halts.
	w.after(day).job(oldFP, false, sshx.KindError)
	if acts := w.step(); has(acts, OutProbe, "") || w.r.Halted != "" {
		t.Fatalf("day 1: acts %+v, halted %q: want holding", acts, w.r.Halted)
	}
	if acts := w.after(day).step(); len(acts) > 0 || !strings.Contains(w.r.Halted, "not even our own jobs") {
		t.Fatalf("day 2: acts %+v, halted %q: want a halt and no logins", acts, w.r.Halted)
	}
	if acts := w.after(day).step(); len(acts) > 0 {
		t.Fatalf("acted while halted: %+v", acts)
	}
}

// TestOutboundVendorMaintenance: the vendor's server is down for a few hours. keyrot's login
// in the middle of it is inconclusive, our jobs time out; nothing of that is about our key.
func TestOutboundVendorMaintenance(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.vendor(desk.ActionKeyAdded, "done")
	w.step()
	w.probeResult(ProbeInconclusive) // maintenance began
	w.step()
	w.after(2*time.Hour).job(oldFP, false, sshx.KindTimeout)
	if acts := w.step(); has(acts, OutProbe, "") || w.r.Halted != "" {
		t.Fatalf("during maintenance: acts %+v, halted %q", acts, w.r.Halted)
	}
	if w.v.Failures != 1 {
		t.Fatalf("failures %d: a timed-out job must not count against the budget", w.v.Failures)
	}
	w.after(4*time.Hour).job(oldFP, true, "") // back up: our job got through
	if !has(w.step(), OutProbe, string(ProbeNewTransfer)) {
		t.Fatalf("no new proof after our job got through (note %q)", w.r.Note)
	}
	w.probeResult(ProbeOK)
	w.step()
	w.probeResult(ProbeOK)
	if !has(w.step(), OutPoint, w.r.NewPath) {
		t.Fatal("no cutover")
	}
	w.wantState(OutProving)
	// A second maintenance night, after the cutover: the job with the new key times out.
	w.after(3*time.Hour).job(newFP, false, sshx.KindTimeout)
	if acts := w.step(); has(acts, OutPoint, w.r.OldPath) || w.r.Halted != "" || !strings.Contains(w.r.Note, "not our key") {
		t.Fatalf("a timeout must not roll back our key: acts %+v, halted %q, note %q", acts, w.r.Halted, w.r.Note)
	}
	w.after(4*time.Hour).job(newFP, true, "")
	w.after(day).step()
	w.wantState(OutAwaitingRemoval)
}

// TestOutboundInconclusiveTwice: after our job got through, keyrot's next login is cut off
// again: that is the vendor stopping keyrot, not a maintenance window.
func TestOutboundInconclusiveTwice(t *testing.T) {
	w := newOutWorld(t)
	w.step()
	w.vendor(desk.ActionKeyAdded, "done")
	w.step()
	w.probeResult(ProbeInconclusive)
	w.step()
	w.after(time.Hour).job(oldFP, true, "")
	w.step()
	w.probeResult(ProbeInconclusive)
	if acts := w.step(); len(acts) > 0 || !strings.Contains(w.r.Halted, "inconclusive again") {
		t.Fatalf("acts %+v, halted %q: want a halt", acts, w.r.Halted)
	}
}

func TestOutboundRemovalClaimedButStillWorks(t *testing.T) {
	w := newOutWorld(t)
	w.r.State, w.r.RemoveAsked, w.r.CutoverAt = OutAwaitingRemoval, w.v.Now, w.v.Now
	w.after(time.Hour).vendor(desk.ActionKeyRemoved, "Removed key "+oldFP)
	w.step()
	w.probeResult(ProbeOK)
	acts := w.step()
	if !has(acts, OutComment, desk.ActionNote) || !w.r.RemoveClaimed.IsZero() {
		t.Fatalf("want the vendor told the key still works: %+v", acts)
	}
	w.wantState(OutAwaitingRemoval)
}

// TestOutboundMFTIgnoresCutover: the pointer moved, but our next job still used the old key.
func TestOutboundMFTIgnoresCutover(t *testing.T) {
	w := newOutWorld(t)
	w.r.State, w.r.CutoverAt = OutProving, w.v.Now
	w.after(4*time.Hour).job(oldFP, true, "")
	w.step()
	if !strings.Contains(w.r.Halted, "not picked up") {
		t.Fatalf("halted %q, note %q", w.r.Halted, w.r.Note)
	}
}
