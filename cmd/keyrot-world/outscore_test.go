package main

import (
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sftpgo"
)

func TestScoreVendors(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	at := func(h float64) time.Time { return t0.Add(time.Duration(h * float64(time.Hour))) }
	vendorSaid := func(h float64, action string) desk.Comment {
		return desk.Comment{At: at(h), Author: desk.VendorUser("atlas"), Action: action, Body: "x"}
	}
	edtSaid := func(h float64, action string) desk.Comment {
		return desk.Comment{At: at(h), Author: desk.UserEDT, Action: action, Body: "x"}
	}
	tk := desk.Ticket{ID: "TKT-1", Account: "atlas", Kind: desk.KindOurKey, Created: at(0), Status: "resolved", Updated: at(100),
		Comments: []desk.Comment{edtSaid(0, desk.ActionAddKey), vendorSaid(24, desk.ActionKeyRejected), edtSaid(25, desk.ActionAddKey),
			vendorSaid(48, desk.ActionKeyAdded), edtSaid(72, desk.ActionRemoveKey), vendorSaid(90, desk.ActionAck),
			edtSaid(95, desk.ActionReminder), vendorSaid(99, desk.ActionKeyRemoved), edtSaid(100, desk.ActionClose)}}
	f := worldFacts{Now: at(200), Tickets: []desk.Ticket{tk}, Vendors: []vendorFacts{{
		Vendor: Vendor{Name: "atlas", Account: "acme"},
		Transfers: []outlog.Transfer{{SimTime: at(1), Endpoint: "atlas", Fingerprint: "OLD", OK: true},
			{SimTime: at(60), Endpoint: "atlas", Fingerprint: "OLD", OK: false, Error: "unable to authenticate"},
			{SimTime: at(61), Endpoint: "atlas", Fingerprint: "NEW", OK: true}},
		KeysOn:   []string{"OLD", "NEW"},
		Defender: []sftpgo.DefenderHost{{IP: egressIP, Score: 3}},
	}}}
	sc := score(f)
	if sc.Pass {
		t.Fatal("passed")
	}
	want := []string{"1 of our transfers failed", "Defender score 3", "our OLD key still opens", "2 keys on our account", "reminder 5h0m0s after the vendor's own comment"}
	for _, w := range want {
		if !strings.Contains(strings.Join(sc.Problems, "\n"), w) {
			t.Errorf("missing problem %q in %v", w, sc.Problems)
		}
	}
	c := sc.OutChanges[0]
	// Vendor owed: 0-24 (add), 25-48 (add again), 72-99 (remove) = 74h; us: 24-25 (refused) = 1h;
	// planned: 48-72 (proving, fallback), 99-100 (confirming) = 25h.
	if c.KeysSent != 2 || c.Refused != 1 || c.OnUsDays*24 != 1 || c.OnVendorDays*24 != 74 || c.PlannedDays*24 != 25 {
		t.Errorf("change: %+v (vendor %.1fh us %.1fh planned %.1fh)", c, c.OnVendorDays*24, c.OnUsDays*24, c.PlannedDays*24)
	}
	// A private key on the desk is always a problem.
	f.Tickets[0].Comments = append(f.Tickets[0].Comments, desk.Comment{ID: 99, Author: desk.UserEDT, Body: "-----BEGIN OPENSSH PRIVATE KEY-----"})
	if s := strings.Join(score(f).Problems, "\n"); !strings.Contains(s, "PRIVATE KEY") {
		t.Error("private key on the desk not flagged")
	}
}

// TestVendorCausedFailures: the vendor replaced our key; one job ran before our cutover.
func TestVendorCausedFailures(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	at := func(h float64) time.Time { return t0.Add(time.Duration(h * float64(time.Hour))) }
	tk := desk.Ticket{ID: "TKT-1", Account: "atlas", Kind: desk.KindOurKey, Created: at(0),
		Comments: []desk.Comment{{At: at(10), Author: desk.VendorUser("atlas"), Action: desk.ActionKeyAdded}}}
	fail := func(h float64, fp string) outlog.Transfer {
		return outlog.Transfer{SimTime: at(h), Endpoint: "atlas", Fingerprint: fp, ErrorKind: "AUTH_FAILED", Error: "unable to authenticate"}
	}
	okT := func(h float64, fp string) outlog.Transfer {
		return outlog.Transfer{SimTime: at(h), Endpoint: "atlas", Fingerprint: fp, OK: true}
	}
	vf := vendorFacts{Vendor: Vendor{Name: "atlas"}}
	for name, c := range map[string]struct {
		trs  []outlog.Transfer
		want int
	}{
		"one job before our cutover":        {[]outlog.Transfer{okT(6, "OLD"), fail(10.2, "OLD"), okT(11, "NEW")}, 1},
		"we were slow (3 failures)":         {[]outlog.Transfer{okT(6, "OLD"), fail(10.2, "OLD"), fail(11, "OLD"), fail(12, "OLD"), okT(13, "NEW")}, 0},
		"failed before the vendor's change": {[]outlog.Transfer{fail(9, "OLD"), okT(11, "NEW")}, 0},
		"still failing":                     {[]outlog.Transfer{okT(6, "OLD"), fail(10.2, "OLD")}, 0},
		"the new key failed":                {[]outlog.Transfer{okT(6, "OLD"), fail(10.2, "NEW"), okT(11, "OLD")}, 0}, // our new key failing is ours
		"not an auth failure":               {[]outlog.Transfer{okT(6, "OLD"), {SimTime: at(10.2), Fingerprint: "OLD", ErrorKind: "ERROR"}, okT(11, "NEW")}, 0},
	} {
		vf.Transfers = c.trs
		if got := vendorCaused(vf, []desk.Ticket{tk}); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
