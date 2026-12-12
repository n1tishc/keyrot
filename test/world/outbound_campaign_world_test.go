//go:build world

package world

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/n1tishc/keyrot/internal/campaign"
	"github.com/n1tishc/keyrot/internal/desk"
)

// TestOutboundCampaign: keyrot changes OUR key on three vendors' own servers, each vendor in its
// own way, and none of our scheduled transfers fails:
//   - Corvid behaves: adds the key next to ours, removes the old one when asked;
//   - Atlas REPLACES our key instead of adding it: keyrot must notice and cut over at once;
//   - Bering accepts only RSA-4096 and promises the removal, doing it only when escalated.
//
// About 16 sim days (16 real minutes; Bering's office is shut at weekends): make test-outbound.
func TestOutboundCampaign(t *testing.T) {
	if os.Getenv("KEYROT_WORLD_LONG") == "" {
		t.Skip("long test (~16 real minutes): make test-outbound")
	}
	reseed(t)
	if out, code := keyrot(t, "campaign", "start", "--endpoint", "atlas,bering,corvid", "--reason", "audit: key too old"); code != 0 {
		t.Fatalf("start: %s", out)
	}
	out, code := keyrot(t, "campaign", "run", "--every", "1s", "--until-done", "--for", "22m")
	t.Log(out)
	if code != 0 {
		t.Fatalf("run exited %d", code)
	}
	js, _ := keyrot(t, "campaign", "status", "--all", "--json")
	var st struct {
		Outbound []campaign.OutRotation `json:"outbound"`
	}
	if err := json.Unmarshal([]byte(js), &st); err != nil || len(st.Outbound) != 3 {
		t.Fatalf("status: %v\n%s", err, js)
	}
	rs := map[string]campaign.OutRotation{}
	for _, r := range st.Outbound {
		rs[r.Endpoint] = r
		if r.State != campaign.OutDone {
			t.Errorf("%s: %s (%s %s)", r.Endpoint, r.State, r.Halted, r.Note)
		}
		// Our key store: the old private key is gone, the pointer names the new one.
		if _, err := os.Stat(r.OldPath); !os.IsNotExist(err) {
			t.Errorf("%s: our old private key %s is still on disk", r.Endpoint, r.OldPath)
		}
		if cur, _ := filepath.EvalSymlinks(filepath.Join(worldDir, ".state", "keys", r.Endpoint+".current")); cur != r.NewPath {
			t.Errorf("%s: pointer at %s, want %s", r.Endpoint, cur, r.NewPath)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	if r := rs["atlas"]; r.OldGoneAt.IsZero() || !r.RemoveAsked.IsZero() {
		t.Errorf("atlas: want the replacement noticed and no removal asked for: %+v", r)
	}
	if r := rs["bering"]; r.KeyType != "rsa-4096" || len(r.Refused) != 1 {
		t.Errorf("bering: key type %q, refused %v", r.KeyType, r.Refused)
	}

	// The tickets tell each story.
	said := func(r campaign.OutRotation, action, text string) bool {
		tk, err := desk.NewClient("http://127.0.0.1:8500", desk.UserEDT).Get(t.Context(), r.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range tk.Comments {
			if c.Action == action && strings.Contains(c.Body, text) {
				return true
			}
		}
		return false
	}
	if !said(rs["atlas"], desk.ActionNote, "replaced rather than added") {
		t.Error("atlas was not told it replaced our key")
	}
	if !said(rs["bering"], desk.ActionEscalation, "") {
		t.Error("bering's promised removal was never escalated")
	}
	if said(rs["corvid"], desk.ActionReminder, "") {
		t.Error("corvid answered in time, yet was reminded")
	}

	// The referee: our MFT's own log, each vendor's server as its admins see it, the desk.
	sc := referee(t, "--vendor", "atlas,bering,corvid")
	if !sc.Pass {
		t.Errorf("scorecard FAIL: %v", sc.Problems)
	}
}
