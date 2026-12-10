package program

import (
	"reflect"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
)

var simPolicy = inventory.Policy{MaxKeyAgeDays: 90, RotationDueWarningDays: 14, CertExpiryWarningDays: 30, VendorNoticeDays: 7}

func TestSynthesizeIsDeterministicAndMatchesTheMix(t *testing.T) {
	o := DefaultSimOptions(5000)
	invA, obsA := Synthesize(simPolicy, o, now)
	invB, obsB := Synthesize(simPolicy, o, now)
	if !reflect.DeepEqual(invA.Endpoints, invB.Endpoints) || !reflect.DeepEqual(obsA, obsB) {
		t.Fatal("same seed must give the same estate")
	}
	if len(invA.Endpoints) != 5000 || len(obsA) != 5000 {
		t.Fatalf("got %d endpoints, %d observations", len(invA.Endpoints), len(obsA))
	}
	certs, legacy, anyTime := 0, 0, 0
	for i, e := range invA.Endpoints {
		if err := e.RotationWindow.Validate(); err != nil {
			t.Fatalf("%s: invalid window: %v", e.Name, err)
		}
		if e.RotationWindow.IsZero() {
			anyTime++
		}
		k := obsA[i].Keys[0]
		if !k.Managed || obsA[i].Endpoint != e.Name {
			t.Fatalf("%s: observation does not match endpoint", e.Name)
		}
		if e.IsCert() != k.Cert {
			t.Fatalf("%s: protocol %s but cert=%v", e.Name, e.Protocol, k.Cert)
		}
		if k.Cert {
			certs++
		} else if now.Sub(k.Created) >= 365*24*time.Hour {
			legacy++
		}
	}
	near := func(name string, got int, want float64, of int) {
		if share := float64(got) / float64(of); share < want-0.03 || share > want+0.03 {
			t.Errorf("%s: share %.3f, want about %.2f", name, share, want)
		}
	}
	near("certificates", certs, o.CertShare, 5000)
	near("never-rotated keys", legacy, o.LegacyShare, 5000-certs)
	near("any-time windows", anyTime, simWindows[0].share, 5000)

	other, _ := Synthesize(simPolicy, SimOptions{Endpoints: 5000, Seed: 7, CertShare: 0.15, LegacyShare: 0.3}, now)
	if reflect.DeepEqual(other.Endpoints, invA.Endpoints) {
		t.Error("a different seed should give a different estate")
	}
}

func TestPlanScalesTo17000Endpoints(t *testing.T) {
	inv, obs := Synthesize(simPolicy, DefaultSimOptions(17000), now)
	start := time.Now()
	items := Plan(simPolicy, inv, obs, now, 30*24*time.Hour)
	elapsed := time.Since(start)
	if len(items) != 17000 {
		t.Fatalf("planned %d items, want 17000", len(items))
	}
	for _, it := range items {
		if it.Status == Unreachable {
			t.Fatalf("%s: unexpectedly unreachable: %s", it.Endpoint, it.Note)
		}
		if it.Planned.Before(now) || it.NotifyBy.Before(now) {
			t.Fatalf("%s: planned %s / notify by %s before now", it.Endpoint, it.Planned, it.NotifyBy)
		}
	}
	// Was ~1 s before the time zone cache and the endpoint index; ~50 ms after. Generous bound for CI.
	if !raceEnabled && elapsed > 2*time.Second {
		t.Errorf("planning 17,000 endpoints took %s", elapsed)
	}
}

func TestPlanKeepsFirstEndpointForDuplicateNames(t *testing.T) {
	inv := &inventory.Inventory{Policy: simPolicy, Endpoints: []inventory.Endpoint{
		{Name: "dup", Vendor: "First"}, {Name: "dup", Vendor: "Second"},
	}}
	obs := []audit.EndpointObservation{{Endpoint: "dup", Keys: []audit.KeyObservation{{Managed: true, Created: now}}},
		{Endpoint: "missing"}}
	items := Plan(simPolicy, inv, obs, now, 30*24*time.Hour)
	if len(items) != 1 || items[0].Vendor != "First" {
		t.Fatalf("got %+v, want one item for the first 'dup'", items)
	}
}

func TestSummarizeBucketsByWeek(t *testing.T) {
	// now is Wednesday 2026-12-02 12:00 UTC, so week 0 starts Monday 2026-11-30.
	at := func(days int) time.Time { return now.AddDate(0, 0, days) }
	items := []Item{
		{Status: Overdue, Planned: at(7), NotifyBy: at(0)},    // rotation week 1, notice week 0
		{Status: AtRisk, Planned: at(8), NotifyBy: at(-6)},    // notice deadline already passed: week 0
		{Status: Scheduled, Planned: at(14), NotifyBy: at(7)}, // rotation week 2, notice week 1
		{Status: NotDue, Planned: at(60), NotifyBy: at(53)},   // both later than 3 weeks
		{Status: Unreachable},                                 // counted, but not scheduled
	}
	s := Summarize(items, now, 3)
	if got := s.Weeks[0].Start; !got.Equal(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("week 0 starts %s, want Monday 2026-11-30", got)
	}
	want := []WeekLoad{{Rotations: 0, Notices: 2}, {Rotations: 2, Notices: 1}, {Rotations: 1, Notices: 0}}
	for i, w := range want {
		if s.Weeks[i].Rotations != w.Rotations || s.Weeks[i].Notices != w.Notices {
			t.Errorf("week %d: got %d rotations / %d notices, want %d / %d", i, s.Weeks[i].Rotations, s.Weeks[i].Notices, w.Rotations, w.Notices)
		}
	}
	if s.RotationsLater != 1 || s.NoticesLater != 1 {
		t.Errorf("later: %d rotations / %d notices, want 1 / 1", s.RotationsLater, s.NoticesLater)
	}
	if s.Items != 5 || s.ByStatus[Unreachable] != 1 || s.ByStatus[Overdue] != 1 {
		t.Errorf("status counts %+v", s.ByStatus)
	}
	if s.Peak.Rotations != 2 || !s.Peak.Start.Equal(s.Weeks[1].Start) {
		t.Errorf("peak %+v, want week 1 with 2 rotations", s.Peak)
	}
}
