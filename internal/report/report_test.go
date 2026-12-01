package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
)

var (
	now    = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	policy = inventory.Policy{AllowedKeyTypes: []string{"ssh-ed25519", "ssh-rsa"}, MinRSABits: 3072,
		MaxKeyAgeDays: 90, RotationDueWarningDays: 14}
)

func key(fp string, age int, managed bool) audit.KeyObservation {
	return audit.KeyObservation{Fingerprint: fp, Type: "ssh-ed25519", Bits: 256, Created: now.AddDate(0, 0, -age),
		AgeSource: audit.AgeFromComment, Managed: managed}
}

func fixture() ([]audit.EndpointObservation, []eventlog.Event) {
	obs := []audit.EndpointObservation{
		{Endpoint: "a", Keys: []audit.KeyObservation{key("A", 5, true)}},                       // healthy, bucket 0-30
		{Endpoint: "b", Keys: []audit.KeyObservation{key("B", 80, true), key("X", 40, false)}}, // due soon + unknown key
		{Endpoint: "c", Keys: []audit.KeyObservation{key("C", 400, true)}},                     // overdue
		{Endpoint: "d", ScanError: "refused", ErrorKind: "UNREACHABLE"},
	}
	t := func(m int) time.Time { return now.Add(time.Duration(-m) * time.Minute) }
	events := []eventlog.Event{
		{Timestamp: t(50), Host: "a", Action: "ROTATE_COMPLETE", Result: "ok", DurationMS: 2000, OldFingerprint: "o", NewFingerprint: "A"},
		{Timestamp: t(40), Host: "b", Action: "ROTATE_COMPLETE", Result: "ok", DurationMS: 4000},
		{Timestamp: t(30), Host: "c", Action: "ROTATE_COMPLETE", Result: "ok", Details: map[string]string{"tool": "ansible"}}, // no duration
		{Timestamp: t(20), Host: "c", Action: "ROTATE_FAILED", Result: "failed", Error: "AUTH_FAILED",
			Details: map[string]string{"failed_step": "PREFLIGHT", "rolled_back": "false"}},
		{Timestamp: t(15), Host: "b", Action: "ROTATE_ROLLBACK", Result: "ok"},
		{Timestamp: t(14), Host: "b", Action: "ROTATE_FAILED", Result: "failed",
			Error: "injected failure (rollback drill) after VERIFY_REVOKED completed", Details: map[string]string{"rolled_back": "true"}},
		{Timestamp: t(10), Host: "b", Action: "HOST_KEY_MISMATCH", Result: "failed"},
		{Timestamp: t(5), Host: "a", Action: "ROTATE_START", Result: "info"},
	}
	return obs, events
}

func TestBuildKPIs(t *testing.T) {
	obs, events := fixture()
	findings := audit.Evaluate(policy, now, obs)
	d := Build(policy, nil, obs, findings, events, now)

	check := func(name string, got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("ManagedKeys", d.ManagedKeys, 3)
	check("AuthorizedKeys", d.AuthorizedKeys, 4)
	check("DueSoon", d.DueSoon, 1)
	check("Overdue", d.Overdue, 1)
	check("EndpointsTotal", d.EndpointsTotal, 4)
	check("EndpointsHealthy", d.EndpointsHealthy, 1) // only "a"; b has UNKNOWN_KEY, c overdue, d unreachable
	if got := d.AgeBucketCounts; got[0] != 1 || got[1] != 2 || got[2] != 1 {
		t.Errorf("age buckets = %v, want [1 2 1]", got)
	}
	// 3 successes, 1 real failure; the drill is excluded from the rate.
	check("RotationsAttempts", d.RotationsAttempts, 4)
	check("RotationSuccess", d.RotationSuccess, 0.75)
	check("Drills", d.Drills, 1)
	check("Rollbacks", d.Rollbacks, 1)
	check("MeanRotation", d.MeanRotation, 3*time.Second) // ansible run without duration excluded
	check("HostKeyIncidents", d.HostKeyIncidents, 1)
	check("lastRotation[c]", d.lastRotation["c"], now.Add(-30*time.Minute))

	status := map[string]string{}
	for _, r := range d.Endpoints {
		status[r.Name] = r.Status
	}
	want := map[string]string{"a": "OK", "b": "VIOLATIONS", "c": "OVERDUE", "d": "UNREACHABLE"}
	for k, v := range want {
		check("status["+k+"]", status[k], v)
	}
	if len(d.RecentRotations) != 5 || !d.RecentRotations[0].When.After(d.RecentRotations[4].When) {
		t.Errorf("recent rotations not newest-first: %+v", d.RecentRotations)
	}
}

func TestNoRotationsYet(t *testing.T) {
	obs, _ := fixture()
	d := Build(policy, nil, obs, nil, nil, now)
	if d.RotationSuccess != -1 || d.MeanRotation != 0 {
		t.Fatalf("success=%v mean=%v", d.RotationSuccess, d.MeanRotation)
	}
}

func TestRenderIsSelfContainedHTML(t *testing.T) {
	obs, events := fixture()
	d := Build(policy, nil, obs, audit.Evaluate(policy, now, obs), events, now)
	var b bytes.Buffer
	if err := Render(&b, d); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	for _, want := range []string{"<!doctype html>", "keys under management", "75%", "UNKNOWN_KEY",
		"chart.js@4.4.1", `integrity="sha384-`, "OVERDUE"} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}
	// Chart data must be emitted as a JS object, not an escaped string.
	if !strings.Contains(html, `var d = {"ageCounts":[1,2,1]`) {
		t.Errorf("chart JSON not embedded as JS object")
	}
}
