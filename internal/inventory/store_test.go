package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreTracksFirstSeenAndRemoval(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(filepath.Join(t.TempDir(), "state", "keyrot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := ObservedKey{Fingerprint: "SHA256:one", Type: "ssh-ed25519", Bits: 256, Comment: "one"}
	k2 := ObservedKey{Fingerprint: "SHA256:two", Type: "ssh-rsa", Bits: 2048, Comment: "two"}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.RecordScan(ctx, "vendor-a", "svc", t0, []ObservedKey{k1, k2}, nil))
	// A failed scan must not mark anything removed.
	must(s.RecordScan(ctx, "vendor-a", "svc", t0.Add(time.Hour), nil, errors.New("connection refused")))
	// Next successful scan: k2 is gone.
	must(s.RecordScan(ctx, "vendor-a", "svc", t0.Add(48*time.Hour), []ObservedKey{k1}, nil))

	keys, err := s.Keys(ctx)
	must(err)
	if len(keys) != 2 {
		t.Fatalf("rows = %d", len(keys))
	}
	byFP := map[string]ObservedKey{}
	for _, k := range keys {
		byFP[k.Fingerprint] = k
	}
	one, two := byFP["SHA256:one"], byFP["SHA256:two"]
	if !one.FirstSeen.Equal(t0) || !one.LastSeen.Equal(t0.Add(48*time.Hour)) || !one.Present {
		t.Errorf("one = %+v", one)
	}
	if two.Present || two.RemovedAt == nil || !two.RemovedAt.Equal(t0.Add(48*time.Hour)) {
		t.Errorf("two should be marked removed at second successful scan: %+v", two)
	}
	fs, err := s.FirstSeen(ctx, "vendor-a", "svc", "SHA256:one")
	must(err)
	if !fs.Equal(t0) {
		t.Errorf("FirstSeen = %v", fs)
	}
	if fs, _ := s.FirstSeen(ctx, "vendor-a", "svc", "SHA256:none"); !fs.IsZero() {
		t.Errorf("unknown key FirstSeen = %v", fs)
	}
}
