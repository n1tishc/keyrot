package audit

import (
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/inventory"
)

var (
	now    = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	policy = inventory.Policy{
		AllowedKeyTypes:        []string{"ssh-ed25519", "ssh-rsa"},
		MinRSABits:             3072,
		MaxKeyAgeDays:          90,
		RotationDueWarningDays: 14,
	}
)

func daysAgo(d int) time.Time { return now.AddDate(0, 0, -d) }

func managed(fp, typ string, bits, age int) KeyObservation {
	return KeyObservation{Fingerprint: fp, Type: typ, Bits: bits, Created: daysAgo(age), AgeSource: AgeFromComment, Managed: true}
}

func codes(fs []Finding, endpoint string) map[Code]int {
	m := map[Code]int{}
	for _, f := range fs {
		if endpoint == "" || f.Endpoint == endpoint {
			m[f.Code]++
		}
	}
	return m
}

func TestHealthyKeyHasNoFindings(t *testing.T) {
	obs := []EndpointObservation{{Endpoint: "a", Account: "u", Keys: []KeyObservation{managed("SHA256:a", "ssh-ed25519", 256, 10)}}}
	if fs := Evaluate(policy, now, obs); len(fs) != 0 {
		t.Fatalf("expected no findings, got %+v", fs)
	}
}

func TestKeyChecks(t *testing.T) {
	cases := []struct {
		name string
		key  KeyObservation
		want map[Code]int
	}{
		{"weak rsa size", managed("SHA256:x", "ssh-rsa", 2048, 1), map[Code]int{WeakKeySize: 1}},
		{"rsa at minimum ok", managed("SHA256:x", "ssh-rsa", 3072, 1), map[Code]int{}},
		{"disallowed algorithm", managed("SHA256:x", "ssh-dss", 1024, 1), map[Code]int{WeakAlgorithm: 1}},
		{"too old", managed("SHA256:x", "ssh-ed25519", 256, 91), map[Code]int{KeyTooOld: 1}},
		{"exactly max age ok but due", managed("SHA256:x", "ssh-ed25519", 256, 90), map[Code]int{RotationDue: 1}},
		{"due soon", managed("SHA256:x", "ssh-ed25519", 256, 80), map[Code]int{RotationDue: 1}},
		{"not yet due", managed("SHA256:x", "ssh-ed25519", 256, 76), map[Code]int{}},
		{"weak and old", managed("SHA256:x", "ssh-rsa", 2048, 900), map[Code]int{WeakKeySize: 1, KeyTooOld: 1}},
		{"unknown key", KeyObservation{Fingerprint: "SHA256:u", Type: "ssh-ed25519", Bits: 256, Created: now}, map[Code]int{UnknownKey: 1}},
		{"approved extra key", KeyObservation{Fingerprint: "SHA256:u", Type: "ssh-ed25519", Bits: 256, Created: now, ApprovedBy: "vendor"}, map[Code]int{}},
		{"unparseable line", KeyObservation{Line: 3, ParseError: "bad"}, map[Code]int{UnparseableKey: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := Evaluate(policy, now, []EndpointObservation{{Endpoint: "a", Account: "u", Keys: []KeyObservation{c.key}}})
			got := codes(fs, "")
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v (%+v)", got, c.want, fs)
			}
			for code, n := range c.want {
				if got[code] != n {
					t.Errorf("%s: got %d, want %d", code, got[code], n)
				}
			}
		})
	}
}

func TestUnknownKeysAreNotWarnedForRotation(t *testing.T) {
	// An old unknown key should be KEY_TOO_OLD + UNKNOWN_KEY, never ROTATION_DUE (we don't rotate it, we revoke it).
	k := KeyObservation{Fingerprint: "SHA256:u", Type: "ssh-ed25519", Bits: 256, Created: daysAgo(85)}
	got := codes(Evaluate(policy, now, []EndpointObservation{{Endpoint: "a", Keys: []KeyObservation{k}}}), "")
	if got[RotationDue] != 0 || got[UnknownKey] != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestDuplicateAcrossEndpoints(t *testing.T) {
	dup := KeyObservation{Fingerprint: "SHA256:dup", Type: "ssh-ed25519", Bits: 256, Created: now, ApprovedBy: "x"}
	obs := []EndpointObservation{
		{Endpoint: "a", Keys: []KeyObservation{managed("SHA256:a", "ssh-ed25519", 256, 1), dup}},
		{Endpoint: "b", Keys: []KeyObservation{managed("SHA256:b", "ssh-ed25519", 256, 1), dup}},
		{Endpoint: "c", Keys: []KeyObservation{managed("SHA256:c", "ssh-ed25519", 256, 1)}},
	}
	fs := Evaluate(policy, now, obs)
	if codes(fs, "a")[DuplicateKey] != 1 || codes(fs, "b")[DuplicateKey] != 1 || codes(fs, "c")[DuplicateKey] != 0 {
		t.Fatalf("duplicate findings wrong: %+v", fs)
	}
	// Same key listed twice on the SAME endpoint is not a cross-vendor duplicate.
	obs = []EndpointObservation{{Endpoint: "a", Keys: []KeyObservation{dup, dup}}}
	if codes(Evaluate(policy, now, obs), "")[DuplicateKey] != 0 {
		t.Fatal("same-endpoint repeat flagged as cross-vendor duplicate")
	}
}

func TestScanFailureIsAnError(t *testing.T) {
	obs := []EndpointObservation{{Endpoint: "b", ScanError: "presented X", ErrorKind: "HOST_KEY_MISMATCH"}}
	fs := Evaluate(policy, now, obs)
	if len(fs) != 1 || fs[0].Code != ScanFailed || fs[0].Severity != SeverityError || !HasErrors(fs) {
		t.Fatalf("got %+v", fs)
	}
}

func TestInsecurePermissions(t *testing.T) {
	obs := []EndpointObservation{{Endpoint: "c", Modes: []PathMode{
		{Path: "/config", Mode: 0o755},
		{Path: "/config/.ssh", Mode: 0o777},
		{Path: "/config/.ssh/authorized_keys", Mode: 0o600},
	}}}
	got := codes(Evaluate(policy, now, obs), "")
	if got[InsecurePermissions] != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestWarningsAloneDoNotFail(t *testing.T) {
	obs := []EndpointObservation{{Endpoint: "b", Keys: []KeyObservation{managed("SHA256:b", "ssh-ed25519", 256, 80)}}}
	fs := Evaluate(policy, now, obs)
	if len(fs) != 1 || HasErrors(fs) {
		t.Fatalf("expected a single warning, got %+v", fs)
	}
}

func TestAgeDays(t *testing.T) {
	if AgeDays(time.Time{}, now) != 0 || AgeDays(now.Add(time.Hour), now) != 0 || AgeDays(daysAgo(7), now) != 7 {
		t.Fatal("AgeDays wrong")
	}
}
