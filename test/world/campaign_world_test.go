//go:build world

package world

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/campaign"
	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// TestCampaignCobalt: keyrot runs a whole inbound key change on its own against the live Cobalt
// partner, from the request to the removal of the old key, and nothing breaks for the partner.
// The quiet window is 8 sim days, so this takes about 10 real minutes: `make test-campaign`.
//
// The test plays referee: it may read the partner's own transfer log (keyrot never does) to
// prove that not a single transfer failed.
func TestCampaignCobalt(t *testing.T) {
	if os.Getenv("KEYROT_WORLD_LONG") == "" {
		t.Skip("long test (~10 real minutes): make test-campaign")
	}
	reseed(t)
	ctx := context.Background()
	gw := client(t)
	before, err := gw.GetUser(ctx, "cobalt")
	if err != nil {
		t.Fatal(err)
	}
	oldFP := before.Keys()[0].Fingerprint

	if out, code := keyrot(t, "campaign", "start", "--account", "cobalt"); code != 0 {
		t.Fatalf("start: %s", out)
	}
	out, code := keyrot(t, "campaign", "run", "--every", "1s", "--until-done", "--for", "14m")
	t.Log(out)
	if code != 0 {
		t.Fatalf("run exited %d", code)
	}
	js, _ := keyrot(t, "campaign", "status", "--all", "--json")
	var st struct {
		Inbound []campaign.Rotation `json:"inbound"`
	}
	if err := json.Unmarshal([]byte(js), &st); err != nil || len(st.Inbound) != 1 {
		t.Fatalf("status: %v\n%s", err, js)
	}
	rs := st.Inbound
	r := rs[0]
	if r.State != campaign.Done {
		t.Fatalf("state %s: %s", r.State, r.Note)
	}

	// The gateway: only the new key is left.
	after, err := gw.GetUser(ctx, "cobalt")
	if err != nil {
		t.Fatal(err)
	}
	if ks := after.Keys(); len(ks) != 1 || ks[0].Fingerprint != r.NewFP || ks[0].Fingerprint == oldFP {
		t.Fatalf("keys left on cobalt: %+v (new %s, old %s)", ks, r.NewFP, oldFP)
	}
	// The old key went only after it had been silent for the whole quiet window.
	removed := *r.OldKeys[0].Removed
	if lastOld := lastLoginWith(t, "cobalt", oldFP); removed.Sub(lastOld).Hours() < 8*24 {
		t.Fatalf("old key removed %v after its last use", removed.Sub(lastOld))
	}
	// The referee's scorecard (the partners' own logs, the desk, the gateway as its admins see
	// it): no partner failed a single transfer, no partner IP is in the Defender, no bad key got
	// in, and the old key went well after its last use.
	sc := referee(t, "--account", "cobalt")
	if len(sc.Changes) != 1 || sc.Changes[0].Ticket != r.TicketID {
		t.Fatalf("scorecard changes: %+v", sc.Changes)
	}
	if c := sc.Changes[0]; c.MarginDays < 8 || c.OnUsDays > 1 {
		t.Errorf("scorecard: old key removed %.1fd after its last use (want >= 8), waited on us %.1fd", c.MarginDays, c.OnUsDays)
	}
	if !sc.Pass {
		t.Errorf("scorecard FAIL: %v", sc.Problems)
	}
	if all := referee(t); !all.Pass { // and nobody else broke meanwhile
		t.Errorf("scorecard (all partners) FAIL: %v", all.Problems)
	}
	// The ticket tells the whole story, and is closed.
	tk, err := desk.NewClient("http://127.0.0.1:8500", desk.UserEDT).Get(ctx, r.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	var seq []string
	for _, c := range tk.Comments {
		seq = append(seq, c.Action)
	}
	t.Logf("ticket %s: %v", tk.ID, seq)
	for _, want := range []string{desk.ActionRequestKey, desk.ActionPublicKey, desk.ActionKeyInstalled, desk.ActionRemovalNotice, desk.ActionOldKeyRemoved, desk.ActionClose} {
		if !contains(seq, want) {
			t.Errorf("ticket has no %s", want)
		}
	}
	// Cobalt switches every server at once: keyrot must never have claimed otherwise.
	if contains(seq, desk.ActionOldKeyInUse) {
		t.Error("keyrot told Cobalt an old key was still in use; nothing used it after the switch")
	}
	if !tk.Closed() {
		t.Error("ticket left open")
	}
}

// scorecard mirrors the parts of keyrot-world's JSON scorecard the test checks.
type scorecard struct {
	Pass     bool     `json:"pass"`
	Problems []string `json:"problems"`
	Changes  []struct {
		Ticket     string  `json:"ticket"`
		MarginDays float64 `json:"removal_margin_days"`
		OnUsDays   float64 `json:"waiting_on_us_days"`
	} `json:"key_changes"`
}

// referee runs keyrot-world score (built by world.sh seed). Exit 2 means FAIL, still a scorecard.
func referee(t *testing.T, args ...string) scorecard {
	t.Helper()
	cmd := exec.Command(filepath.Join(repoRoot, "bin", "keyrot-world"), append([]string{"score", "--json"}, args...)...)
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 2) {
		t.Fatalf("keyrot-world score: %v\n%s", err, out)
	}
	var sc scorecard
	if err := json.Unmarshal(out, &sc); err != nil {
		t.Fatalf("scorecard: %v\n%s", err, out)
	}
	return sc
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// lastLoginWith is the sim time of the account's last login with a key (from the gateway log).
func lastLoginWith(t *testing.T, account, fp string) time.Time {
	t.Helper()
	clock, err := simclock.Load(filepath.Join(worldDir, ".sim", "clock.json"))
	if err != nil {
		t.Fatal(err)
	}
	logins, err := sftpgo.ReadLogins(filepath.Join(worldDir, ".state", "gateway-logs", "sftpgo.log"))
	if err != nil {
		t.Fatal(err)
	}
	var last time.Time
	for _, l := range logins {
		if l.Username == account && l.Fingerprint == fp && l.Time.After(last) {
			last = l.Time
		}
	}
	if last.IsZero() {
		t.Fatalf("%s never logged in with %s", account, fp)
	}
	return clock.ToSim(last)
}

// TestScorecardCalmWorld: right after a reseed nothing has changed, so the referee must pass,
// see every partner and find no key change on the desk. (It checks the plumbing: admin login,
// the desk's store, the partners' key files and logs.)
func TestScorecardCalmWorld(t *testing.T) {
	reseed(t)
	time.Sleep(3 * time.Second) // a few sim hours: let the partners send something
	cmd := exec.Command(filepath.Join(repoRoot, "bin", "keyrot-world"), "score")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("keyrot-world score: %v", err)
	}
	sc := referee(t)
	if !sc.Pass || len(sc.Changes) != 0 {
		t.Fatalf("calm world: pass %v, changes %+v, problems %v", sc.Pass, sc.Changes, sc.Problems)
	}
}
