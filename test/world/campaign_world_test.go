//go:build world

package world

import (
	"context"
	"encoding/json"
	"os"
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
	var rs []campaign.Rotation
	if err := json.Unmarshal([]byte(js), &rs); err != nil || len(rs) != 1 {
		t.Fatalf("status: %v\n%s", err, js)
	}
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
	// The partner never failed: not one transfer, no defender score on its IP.
	for _, tr := range transfers(t, "cobalt") {
		if !tr.OK {
			t.Errorf("partner transfer failed during the campaign: %+v", tr)
		}
	}
	hosts, err := gw.DefenderHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.IP == "172.30.0.22" {
			t.Errorf("defender has the partner's IP: %+v", h)
		}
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
