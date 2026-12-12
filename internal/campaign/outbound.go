package campaign

// Outbound: OUR key on a vendor's own server. The mirror image of the inbound campaign: we own
// the private key, the vendor's admins own the key store. keyrot cannot see the vendor's key
// list, so it proves every step with logins of its own, from the same egress IP as our scheduled
// jobs, and reads our jobs' transfer log. Every failed login scores against our IP on the
// vendor's brute-force protection, which we cannot see either: a probe budget keeps keyrot (and
// our failing jobs) well below it, and anything that looks like a block stops keyrot cold.
//
//	AWAITING_ADD      new key generated; asked the vendor to ADD its public key next to the current one
//	VERIFYING_NEW     vendor says it is installed: log in with it and move a file; check the old key still works
//	PROVING           our jobs now use the new key (pointer moved); waiting for a production transfer with it
//	AWAITING_REMOVAL  asked the vendor to remove the old key; it is gone when the vendor rejects it
//	DONE              ticket closed, old private key deleted

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// OutState is the state of one outbound key change.
type OutState string

const (
	OutAwaitingAdd     OutState = "AWAITING_ADD"
	OutVerifying       OutState = "VERIFYING_NEW"
	OutProving         OutState = "PROVING"
	OutAwaitingRemoval OutState = "AWAITING_REMOVAL"
	OutDone            OutState = "DONE"
)

// Active reports whether keyrot still drives the key change.
func (s OutState) Active() bool { return s != OutDone }

// OnVendor: the vendor owes us something (install our key, remove the old one).
const OnVendor = "vendor"

// ProbeKind is one of keyrot's own logins at the vendor.
type ProbeKind string

const (
	ProbeNewTransfer ProbeKind = "new_transfer" // log in with the new key and round-trip a file
	ProbeOldAuth     ProbeKind = "old_auth"     // does the old key still log in? (free while it does)
)

// Probe outcomes. Only "ok" costs nothing at the vendor's brute-force protection.
const (
	ProbeOK           = "ok"
	ProbeRejected     = "rejected"     // the vendor refused the key at authentication
	ProbeInconclusive = "inconclusive" // anything else: handshake cut, timeout, unreachable
)

// ProbeResult is one probe as carried out (engine) and recorded (durably, per vendor).
type ProbeResult struct {
	ID          int64     `json:"id"`
	At          time.Time `json:"at"`
	Kind        ProbeKind `json:"kind"`
	Fingerprint string    `json:"fingerprint"`
	Outcome     string    `json:"outcome"`
	Error       string    `json:"error,omitempty"`
}

// OutPolicy is how an outbound key change behaves. Durations are sim time.
type OutPolicy struct {
	RemindAfter   time.Duration
	EscalateAfter time.Duration
	StuckAfter    time.Duration
	Grace         time.Duration // after cutover: keep the old key at least this long (and until a production transfer)
	RecheckOld    time.Duration // waiting for removal: look whether the old key still logs in this often
	Budget        int           // failed logins against the vendor (ours + our jobs') tolerated in Window
	Window        time.Duration
	MinRSABits    int
	AllowedTypes  []string // ssh wire types our policy allows
	Contact       string   // the vendor's contact (escalations)
}

// OutRotation is one change of our key on one vendor endpoint. All times are sim time.
type OutRotation struct {
	ID       string `json:"id"` // also the ticket's ref
	Endpoint string `json:"endpoint"`
	Vendor   string `json:"vendor"`
	Account  string `json:"account"` // our account on the vendor's server
	TicketID string `json:"ticket"`
	Reason   string `json:"reason"`

	State   OutState  `json:"state"`
	Started time.Time `json:"started"`
	Since   time.Time `json:"since"`

	WaitingSince time.Time `json:"waiting_since"`
	Reminded     bool      `json:"reminded,omitempty"`
	Escalated    bool      `json:"escalated,omitempty"`
	Stuck        bool      `json:"stuck,omitempty"`
	Seen         int       `json:"seen"`
	VendorSpoke  time.Time `json:"vendor_spoke,omitempty"`
	ProbesSeen   int64     `json:"probes_seen"`

	OldPath string   `json:"old_path"` // our current private key (what the pointer named at the start)
	OldFP   string   `json:"old_fingerprint"`
	KeyType string   `json:"key_type,omitempty"` // what the new key must be ("" = ed25519)
	NewPath string   `json:"new_path,omitempty"` // "" = not generated yet (the engine generates and saves it first)
	NewFP   string   `json:"new_fingerprint,omitempty"`
	NewLine string   `json:"new_line,omitempty"`
	Refused []string `json:"refused,omitempty"` // fingerprints of our keys the vendor refused (deleted)

	AddRequested  time.Time `json:"add_requested,omitzero"`
	AddClaimed    time.Time `json:"add_claimed,omitzero"`
	ClaimsFailed  int       `json:"claims_failed,omitempty"` // "installed", but our login with it was rejected
	NewProven     time.Time `json:"new_proven,omitzero"`
	OldAliveAt    time.Time `json:"old_alive_at,omitzero"` // latest probe that showed the old key still logs in
	OldGoneAt     time.Time `json:"old_gone_at,omitzero"`  // first evidence the vendor rejects the old key
	CutoverAt     time.Time `json:"cutover_at,omitzero"`
	Emergency     bool      `json:"emergency,omitempty"` // cut over because the old key had stopped working
	ProductionAt  time.Time `json:"production_at,omitzero"`
	RemoveAsked   time.Time `json:"remove_asked,omitzero"`
	RemoveClaimed time.Time `json:"remove_claimed,omitzero"`

	// Unsure: keyrot's last login at the vendor was inconclusive (timed out, or the handshake
	// was cut), and no login has answered since. keyrot cannot tell a vendor's maintenance window
	// from a block on our egress IP by its own login, so it probes again only once one of OUR
	// scheduled jobs has got through after it: that proves the path is open and the IP not
	// blocked. UnsureCount counts inconclusive logins in a row; the second one halts.
	Unsure      time.Time `json:"unsure,omitzero"`
	UnsureCount int       `json:"unsure_count,omitempty"`

	// Halted: keyrot stops acting (no probes, no key moves) and a person takes over. Set when a
	// probe was inconclusive twice in a row, or nothing got through for UnsureMax after one,
	// when our transfers fail at authentication, or when the vendor wants something our policy
	// does not allow.
	Halted   string    `json:"halted,omitempty"`
	HaltedAt time.Time `json:"halted_at,omitzero"`
	Note     string    `json:"note,omitempty"`
	Events   []Event   `json:"events,omitempty"`
}

// WaitingOn says whose move it is; "" when finished.
func (r OutRotation) WaitingOn() (string, time.Time) {
	switch {
	case !r.State.Active():
		return "", time.Time{}
	case r.Halted != "":
		return OnUs, r.HaltedAt
	case strings.HasPrefix(r.Note, needsHuman):
		return OnUs, r.VendorSpoke
	case r.State == OutAwaitingAdd && !r.AddRequested.IsZero():
		return OnVendor, r.WaitingSince
	case r.State == OutAwaitingRemoval && r.RemoveClaimed.IsZero():
		return OnVendor, r.WaitingSince
	}
	return OnPlan, r.Since
}

// OutView is the world as the engine saw it just now.
type OutView struct {
	Now      time.Time
	Ticket   desk.Ticket
	Probes   []ProbeResult     // this rotation's probes the rotation has not read yet (ID > ProbesSeen)
	Jobs     []outlog.Transfer // our scheduled transfers to this endpoint since the change started
	Failures int               // failed logins against this vendor in Policy.Window (our probes + our jobs)
	Policy   OutPolicy
}

// OutActionKind is what Engine must do for an outbound key change.
type OutActionKind string

const (
	OutComment OutActionKind = "comment"
	OutProbe   OutActionKind = "probe"   // log in at the vendor (counts against the budget if it fails)
	OutPoint   OutActionKind = "point"   // repoint <endpoint>.current at Path: what our jobs use
	OutDiscard OutActionKind = "discard" // delete our private key at Path (never the one in use)
)

// OutAction is one side effect; each is safe to repeat (comments: AlreadySaid; Point: same
// target; Discard: already gone is fine). A probe is not repeated by a replay: its result is
// recorded before the next step.
type OutAction struct {
	Kind    OutActionKind   `json:"kind"`
	Comment desk.NewComment `json:"comment,omitzero"`
	Probe   ProbeKind       `json:"probe,omitempty"`
	Path    string          `json:"path,omitempty"`
}

// StepOut advances an outbound key change by one look at the world.
func StepOut(r OutRotation, v OutView) (OutRotation, []OutAction) {
	r.Events = slices.Clone(r.Events)
	r.Refused = slices.Clone(r.Refused)
	s := &outStepper{r: r, v: v}
	s.r.Note = ""
	s.readProbes()
	s.readTicket()
	if s.r.State.Active() {
		s.advance()
	}
	return s.r, s.acts
}

type outStepper struct {
	r    OutRotation
	v    OutView
	acts []OutAction
}

func (s *outStepper) event(format string, a ...any) {
	s.r.Events = append(s.r.Events, Event{At: s.v.Now, State: State(s.r.State), Msg: fmt.Sprintf(format, a...)})
}

func (s *outStepper) to(st OutState, format string, a ...any) {
	s.r.State, s.r.Since = st, s.v.Now
	s.event(format, a...)
}

func (s *outStepper) comment(action, body string) {
	s.acts = append(s.acts, OutAction{Kind: OutComment, Comment: desk.NewComment{Action: action, Body: body}})
}

func (s *outStepper) handover(at time.Time) {
	s.r.WaitingSince, s.r.Reminded, s.r.Escalated, s.r.Stuck = at, false, false, false
}

func (s *outStepper) halt(format string, a ...any) {
	s.r.Halted, s.r.HaltedAt = fmt.Sprintf(format, a...), s.v.Now
	s.event("HALTED, a person takes over: %s", s.r.Halted)
}

// readProbes takes in the results of keyrot's own logins at the vendor.
func (s *outStepper) readProbes() {
	for _, p := range s.v.Probes {
		if p.ID <= s.r.ProbesSeen {
			continue
		}
		s.r.ProbesSeen = p.ID
		if p.Outcome == ProbeInconclusive {
			// Not a "no" from the vendor. A cut handshake or a timeout is what a blocked IP looks
			// like, and also what a vendor's maintenance window looks like: trying again at once
			// could deepen a block that hits our production jobs too. Wait for one of our jobs
			// to get through; a second inconclusive login in a row is no maintenance window.
			s.r.UnsureCount++
			if s.r.UnsureCount >= 2 {
				s.halt("our %s login at %s was inconclusive again (%s), after one of our jobs had got through: "+
					"the vendor may be blocking our logins; keyrot will not try again", p.Kind, s.r.Endpoint, short(p.Error))
				continue
			}
			s.r.Unsure = p.At
			s.event("our %s login was inconclusive (%s): no more logins until one of our jobs gets through", p.Kind, short(p.Error))
			continue
		}
		s.r.Unsure, s.r.UnsureCount = time.Time{}, 0
		switch p.Kind {
		case ProbeNewTransfer:
			if p.Outcome == ProbeOK {
				s.r.NewProven = p.At
				s.event("our new key %s logs in and moves a file", p.Fingerprint)
				continue
			}
			s.r.ClaimsFailed++
			s.r.AddClaimed = time.Time{}
			s.event("the vendor said our new key is installed, but it was REJECTED at login")
			if s.r.ClaimsFailed >= 2 {
				s.halt("the vendor said twice that our new key is installed, and it was rejected both times")
				continue
			}
			s.comment(desk.ActionNote, fmt.Sprintf("You told us our new key %s is installed on account %q, but our login with it at %s was rejected. "+
				"Please check that the public key in this ticket was added to account %q, next to the current key, and tell us when it is.",
				s.r.NewFP, s.r.Account, p.At.Format("2006-01-02 15:04"), s.r.Account))
			s.handover(s.v.Now)
			s.to(OutAwaitingAdd, "asked the vendor again to install our new key")
		case ProbeOldAuth:
			if p.Outcome == ProbeOK {
				s.r.OldAliveAt = p.At
				if !s.r.RemoveClaimed.IsZero() && s.r.State == OutAwaitingRemoval {
					s.comment(desk.ActionNote, fmt.Sprintf("You told us our old key %s was removed from account %q, but it still logs in (checked %s). "+
						"Please remove it: a key we no longer use should not open our account.", s.r.OldFP, s.r.Account, p.At.Format("2006-01-02 15:04")))
					s.r.RemoveClaimed = time.Time{}
					s.handover(s.v.Now)
					s.event("the vendor said the old key is removed, but it still logs in: told them")
				}
				continue
			}
			if s.r.OldGoneAt.IsZero() {
				s.r.OldGoneAt = p.At
				s.event("the vendor now REJECTS our old key %s", p.Fingerprint)
			}
		}
	}
}

// readTicket processes the vendor's new comments.
func (s *outStepper) readTicket() {
	cs := s.v.Ticket.Comments
	for i := s.r.Seen; i < len(cs); i++ {
		c := cs[i]
		if c.Author == desk.UserEDT {
			if c.Action == desk.ActionAnswer {
				s.handover(c.At)
				s.event("EDT answered the vendor's question")
			}
			continue
		}
		if c.Author != desk.VendorUser(s.r.Endpoint) {
			continue
		}
		s.r.VendorSpoke = c.At
		s.handover(c.At)
		switch c.Action {
		case desk.ActionKeyAdded:
			if s.r.State == OutAwaitingAdd && !s.r.AddRequested.IsZero() && s.r.NewPath != "" {
				s.r.AddClaimed = c.At
				s.to(OutVerifying, "vendor says our new key is installed: proving it ourselves")
			}
		case desk.ActionKeyRejected:
			if s.r.State == OutAwaitingAdd {
				s.refused(c.Body)
			}
		case desk.ActionKeyRemoved:
			if s.r.State == OutAwaitingRemoval {
				s.r.RemoveClaimed = c.At
				s.event("vendor says the old key is removed: checking")
			}
		default:
			s.event("vendor says: %s", short(c.Body))
		}
	}
	s.r.Seen = len(cs)
}

var (
	rsaBitsWords = regexp.MustCompile(`(?i)\bRSA\b[^.\d]*?(\d{4,5})[\s-]*bits?\b`)
	rsaBitsName  = regexp.MustCompile(`(?i)\bRSA-(\d{4,5})\b`)
)

// WantedRSABits reads, from a vendor's refusal in prose, the RSA key size it asks for (0: none
// found). Conservative on purpose: anything it cannot read goes to a person.
func WantedRSABits(body string) int {
	for _, re := range []*regexp.Regexp{rsaBitsWords, rsaBitsName} {
		if m := re.FindStringSubmatch(body); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
	}
	return 0
}

// refused: the vendor will not install our key. If it wants an RSA key of a size our policy
// allows, make one; never weaker than policy, never something unparsed.
func (s *outStepper) refused(body string) {
	bits := WantedRSABits(body)
	want := fmt.Sprintf("rsa-%d", bits)
	switch {
	case bits == 0:
		s.halt("the vendor refused our new key and keyrot cannot tell what it wants: %q", short(body))
	case !slices.Contains(s.v.Policy.AllowedTypes, ssh.KeyAlgoRSA):
		s.halt("the vendor accepts only RSA-%d keys, and our policy does not allow RSA", bits)
	case bits < s.v.Policy.MinRSABits:
		s.halt("the vendor asks for RSA-%d, below our policy minimum of RSA-%d: not lowering our standard", bits, s.v.Policy.MinRSABits)
	case bits > 8192:
		s.halt("the vendor asks for RSA-%d; keyrot does not generate keys over 8192 bits", bits)
	case s.r.KeyType == want:
		s.halt("the vendor refused our RSA-%d key too: %q", bits, short(body))
	default:
		s.acts = append(s.acts, OutAction{Kind: OutDiscard, Path: s.r.NewPath})
		s.r.Refused = append(s.r.Refused, s.r.NewFP)
		s.event("vendor accepts only RSA-%d (our policy minimum is RSA-%d): deleting the refused key %s, generating an RSA-%d key",
			bits, s.v.Policy.MinRSABits, s.r.NewFP, bits)
		s.r.KeyType = want
		s.r.NewPath, s.r.NewFP, s.r.NewLine, s.r.AddRequested = "", "", "", time.Time{}
	}
}

// oldDeadInProduction: our scheduled jobs failed at AUTHENTICATION with the old key after we
// asked for the new one: the vendor has (most likely) replaced the key instead of adding it.
func (s *outStepper) oldDeadInProduction() (outlog.Transfer, bool) {
	for _, j := range s.v.Jobs {
		if !j.OK && j.ErrorKind == sshx.KindAuthFailed && j.Fingerprint == s.r.OldFP && j.SimTime.After(s.r.AddRequested) {
			return j, true
		}
	}
	return outlog.Transfer{}, false
}

// UnsureMax is how long keyrot waits after an inconclusive login for one of our jobs to get
// through before it halts: longer than a maintenance window, shorter than a ban.
const UnsureMax = 48 * time.Hour

// unsure handles an inconclusive login that no later login has answered. It reports whether
// keyrot must hold its logins: until one of our jobs gets through after it.
func (s *outStepper) unsure() bool {
	if s.r.Unsure.IsZero() {
		return false
	}
	for _, j := range s.v.Jobs {
		if j.OK && j.SimTime.After(s.r.Unsure) {
			s.event("our transfer at %s got through: the path to %s is open again", j.SimTime.Format("2006-01-02 15:04"), s.r.Endpoint)
			s.r.Unsure = time.Time{}
			return false
		}
	}
	if s.v.Now.Sub(s.r.Unsure) >= UnsureMax {
		s.halt("nothing has got through to %s since our inconclusive login at %s, not even our own jobs, for %s: "+
			"the vendor is down or blocking our egress IP", s.r.Endpoint, s.r.Unsure.Format("2006-01-02 15:04"), days(UnsureMax))
		return true
	}
	return true
}

// probe asks the engine for one login at the vendor, if the budget allows a failure and no
// inconclusive login is still unanswered.
func (s *outStepper) probe(k ProbeKind, why string) bool {
	if s.unsure() {
		if s.r.Halted == "" {
			s.r.Note = fmt.Sprintf("holding (%s): our login at %s was inconclusive; waiting for one of our jobs to get through before trying again",
				why, s.r.Unsure.Format("2006-01-02 15:04"))
		}
		return false
	}
	if s.v.Failures >= s.v.Policy.Budget {
		s.r.Note = fmt.Sprintf("holding (%s): %d failed login(s) against %s in the last %s, budget %d; waiting for them to age out",
			why, s.v.Failures, s.r.Endpoint, days(s.v.Policy.Window), s.v.Policy.Budget)
		return false
	}
	s.acts = append(s.acts, OutAction{Kind: OutProbe, Probe: k})
	return true
}

func (s *outStepper) advance() {
	if s.r.Halted != "" {
		s.r.Note = needsHuman + ": " + s.r.Halted + " (keyrot campaign resume --endpoint " + s.r.Endpoint + ")"
		return
	}
	switch s.r.State {
	case OutAwaitingAdd:
		s.awaitingAdd()
	case OutVerifying:
		s.verifying()
	case OutProving:
		s.proving()
	case OutAwaitingRemoval:
		s.awaitingRemoval()
	}
}

func (s *outStepper) awaitingAdd() {
	if s.r.NewPath == "" {
		s.r.Note = "generating our new key"
		return
	}
	if s.r.AddRequested.IsZero() {
		s.acts = append(s.acts, OutAction{Kind: OutComment, Comment: desk.NewComment{Action: desk.ActionAddKey, PublicKey: s.r.NewLine,
			Body: fmt.Sprintf("Please ADD this public key (%s) to our account %q, next to the current one. Do not remove the current key yet: "+
				"our transfers use it until we have switched. We will ask you to remove it once the new key is in use.", s.r.NewFP, s.r.Account)}})
		s.r.AddRequested = s.v.Now
		s.handover(s.v.Now)
		s.event("asked the vendor to add our new key %s", s.r.NewFP)
		return
	}
	if j, dead := s.oldDeadInProduction(); dead {
		s.emergency(j)
		return
	}
	if s.humanTurn() {
		return
	}
	s.nudge(fmt.Sprintf("please add our new public key %s to account %q (it is in this ticket), next to the current key", s.r.NewFP, s.r.Account))
	if s.r.Note == "" {
		s.r.Note = "waiting for the vendor to install our new key"
	}
}

func (s *outStepper) verifying() {
	if j, dead := s.oldDeadInProduction(); dead && s.r.NewProven.IsZero() {
		s.emergency(j)
		return
	}
	if s.r.NewProven.IsZero() {
		if s.probe(ProbeNewTransfer, "to prove our new key") {
			s.r.Note = "proving our new key"
		}
		return
	}
	if s.r.OldAliveAt.IsZero() && s.r.OldGoneAt.IsZero() {
		if j, dead := s.oldDeadInProduction(); dead {
			s.r.OldGoneAt = j.SimTime // our jobs proved it already: no need to spend a login on it
		} else if s.probe(ProbeOldAuth, "to check the old key still works") {
			s.r.Note = "checking the old key still works"
			return
		} else {
			return
		}
	}
	s.cutover(false)
}

// emergency: our jobs fail with the old key. Moving them to the new key cannot make that worse
// (the old key is already refused), so it needs no probe: the next job proves the new key.
func (s *outStepper) emergency(j outlog.Transfer) {
	if s.r.OldGoneAt.IsZero() {
		s.r.OldGoneAt = j.SimTime
	}
	s.event("our transfer at %s was REJECTED with the old key %s: switching our jobs to the new key at once", j.SimTime.Format("2006-01-02 15:04"), s.r.OldFP)
	s.cutover(true)
}

func (s *outStepper) cutover(emergency bool) {
	s.acts = append(s.acts, OutAction{Kind: OutPoint, Path: s.r.NewPath})
	s.r.CutoverAt, s.r.Emergency = s.v.Now, emergency
	if !s.r.OldGoneAt.IsZero() {
		s.comment(desk.ActionNote, fmt.Sprintf("Our current key %s stopped working on account %q at %s, before we had switched: "+
			"it looks as if it was replaced rather than added to. We have moved our transfers to the new key %s. "+
			"Next time, please add a new key next to the current one: replacing it stops our transfers to you until we notice.",
			s.r.OldFP, s.r.Account, s.r.OldGoneAt.Format("2006-01-02 15:04"), s.r.NewFP))
		s.to(OutProving, "CUTOVER (old key already refused by the vendor): our jobs now use %s", s.r.NewFP)
		return
	}
	s.to(OutProving, "cutover: our jobs now use %s; the old key still works as a fallback", s.r.NewFP)
}

func (s *outStepper) proving() {
	var notKey string // the latest failure that was not about our key
	for _, j := range s.v.Jobs {
		if j.Fingerprint == s.r.OldFP && j.SimTime.After(s.r.CutoverAt) {
			// A job that STARTED after the pointer moved, and still used the old key: our MFT has
			// not picked up the new key (many load keys into their own store and need a reload).
			// Waiting would wait forever; if the vendor refuses the old key, transfers are down.
			s.halt("our transfer at %s still used the OLD key %s, after the cutover at %s: our MFT has not picked up the new key "+
				"(it may need a reload or a key-store import)", j.SimTime.Format("2006-01-02 15:04"), s.r.OldFP, s.r.CutoverAt.Format("2006-01-02 15:04"))
			return
		}
		if j.Fingerprint != s.r.NewFP || j.SimTime.Before(s.r.CutoverAt) {
			continue
		}
		if !j.OK && j.ErrorKind != sshx.KindAuthFailed {
			// Timed out, unreachable, cut off: the network or the vendor's server, not our key.
			// Moving our jobs back to the old key would not help them; wait for the next one.
			notKey = fmt.Sprintf("our transfer at %s failed for a reason that is not our key (%s %s); waiting for the next one",
				j.SimTime.Format("2006-01-02 15:04"), j.ErrorKind, short(j.Error))
			continue
		}
		if !j.OK {
			if s.r.OldGoneAt.IsZero() {
				s.acts = append(s.acts, OutAction{Kind: OutPoint, Path: s.r.OldPath})
				s.halt("our transfer at %s failed with the new key (%s %s): switched our jobs back to the old key, which still works",
					j.SimTime.Format("2006-01-02 15:04"), j.ErrorKind, short(j.Error))
				return
			}
			s.halt("our transfers to %s are DOWN: the new key fails (%s %s) and the vendor refuses the old one",
				s.r.Endpoint, j.ErrorKind, short(j.Error))
			return
		}
		if s.r.ProductionAt.IsZero() {
			s.r.ProductionAt = j.SimTime
			s.event("our scheduled transfer at %s used the new key", j.SimTime.Format("2006-01-02 15:04"))
		}
	}
	if s.r.ProductionAt.IsZero() {
		s.r.Note = cmp.Or(notKey, "waiting for our next scheduled transfer to use the new key")
		return
	}
	if !s.r.OldGoneAt.IsZero() {
		s.finish("it was replaced, not added, on " + s.r.OldGoneAt.Format("2006-01-02 15:04"))
		return
	}
	if s.v.Now.Sub(s.r.CutoverAt) < s.v.Policy.Grace {
		s.r.Note = "keeping the old key as a fallback until " + s.r.CutoverAt.Add(s.v.Policy.Grace).Format("2006-01-02 15:04")
		return
	}
	// Only the OLD fingerprint in this comment: a vendor's admin (or script) that picks the
	// first fingerprint it sees must not be able to pick the key we now depend on.
	s.comment(desk.ActionRemoveKey, fmt.Sprintf("Please remove our old key %s from account %q. Our transfers to you have used the new key since %s.",
		s.r.OldFP, s.r.Account, s.r.ProductionAt.Format("2006-01-02 15:04")))
	s.r.RemoveAsked = s.v.Now
	s.handover(s.v.Now)
	s.to(OutAwaitingRemoval, "new key proven in production; asked the vendor to remove the old key %s", s.r.OldFP)
}

func (s *outStepper) awaitingRemoval() {
	if !s.r.OldGoneAt.IsZero() {
		s.finish("removal confirmed by a refused login")
		return
	}
	if !s.r.RemoveClaimed.IsZero() && s.r.OldAliveAt.Before(s.r.RemoveClaimed) {
		if s.probe(ProbeOldAuth, "to confirm the old key was removed") {
			s.r.Note = "confirming the old key is gone"
		}
		return
	}
	last := s.r.OldAliveAt
	if last.Before(s.r.RemoveAsked) {
		last = s.r.RemoveAsked
	}
	if s.v.Now.Sub(last) >= s.v.Policy.RecheckOld {
		// Free while the key still works; the one rejection that ends it is the proof we need.
		if s.probe(ProbeOldAuth, "daily check of the old key") {
			return
		}
	}
	if s.humanTurn() {
		return
	}
	s.nudge(fmt.Sprintf("please remove our old key %s from account %q", s.r.OldFP, s.r.Account))
	if s.r.Note == "" {
		s.r.Note = "waiting for the vendor to remove the old key"
	}
}

func (s *outStepper) finish(why string) {
	s.acts = append(s.acts, OutAction{Kind: OutDiscard, Path: s.r.OldPath})
	s.comment(desk.ActionClose, fmt.Sprintf("Key change complete: our account %q now works only with our new key %s. Thank you.", s.r.Account, s.r.NewFP))
	s.to(OutDone, "done: the vendor refuses our old key %s (%s); our private copy deleted", s.r.OldFP, why)
}

func (s *outStepper) humanTurn() bool {
	if NeedsHuman(s.v.Ticket) {
		s.r.Note = needsHuman + ": the vendor asked a question (keyrot campaign reply --endpoint " + s.r.Endpoint + ")"
		return true
	}
	return false
}

func (s *outStepper) nudge(what string) {
	p, w, now := s.v.Policy, s.r.WaitingSince, s.v.Now
	silent := days(now.Sub(w))
	if !s.r.Reminded && now.Sub(w) >= p.RemindAfter {
		s.r.Reminded = true
		s.comment(desk.ActionReminder, fmt.Sprintf("Reminder: %s. No reply since %s.", what, w.Format("Mon 2 Jan")))
		s.event("reminded the vendor (silent %s)", silent)
	}
	if !s.r.Escalated && now.Sub(w) >= p.EscalateAfter {
		s.r.Escalated = true
		s.comment(desk.ActionEscalation, fmt.Sprintf("Escalation: %s. No reply since %s. Escalated to %s.", what, w.Format("Mon 2 Jan"), orDash(p.Contact)))
		s.event("escalated (silent %s)", silent)
	}
	if !s.r.Stuck && now.Sub(w) >= p.StuckAfter {
		s.r.Stuck = true
		s.event("STUCK: vendor silent %s after escalation; needs a person", silent)
	}
	if s.r.Stuck {
		s.r.Note = "STUCK on vendor: silent " + silent
	}
}
