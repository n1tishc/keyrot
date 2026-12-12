package simclock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScaledClock(t *testing.T) {
	realEpoch := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	simEpoch := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	real := realEpoch
	c := &Clock{RealEpoch: realEpoch, SimEpoch: simEpoch, Scale: 1440, now: func() time.Time { return real }}

	if !c.Now().Equal(simEpoch) {
		t.Fatalf("at epoch: %v", c.Now())
	}
	real = realEpoch.Add(time.Minute)
	if want := simEpoch.Add(24 * time.Hour); !c.Now().Equal(want) {
		t.Fatalf("one real minute later: %v, want %v", c.Now(), want)
	}
	if got := c.ToReal(simEpoch.Add(48 * time.Hour)); !got.Equal(realEpoch.Add(2 * time.Minute)) {
		t.Fatalf("ToReal: %v", got)
	}
	if d := c.RealDuration(3 * 24 * time.Hour); d != 3*time.Minute {
		t.Fatalf("RealDuration: %v", d)
	}
	if d := c.SimDuration(30 * time.Second); d != 12*time.Hour {
		t.Fatalf("SimDuration: %v", d)
	}
	// A gateway log line written 90 real seconds after the epoch happened 1.5 sim days in.
	if got := c.ToSim(realEpoch.Add(90 * time.Second)); !got.Equal(simEpoch.Add(36 * time.Hour)) {
		t.Fatalf("ToSim: %v", got)
	}
}

func TestLoadSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clock.json")
	c, err := Load(path)
	if err != nil || c.Scale != 1 {
		t.Fatalf("missing file must give the real clock: %+v %v", c, err)
	}
	c, err = New(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), 1440)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.Scale != 1440 || !got.SimEpoch.Equal(c.SimEpoch) || !got.RealEpoch.Equal(c.RealEpoch) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := New(time.Now(), 0.5); err == nil {
		t.Fatal("scale < 1 accepted")
	}
	_ = os.WriteFile(path, []byte(`{"scale":2}`), 0o644)
	if _, err := Load(path); err == nil {
		t.Fatal("incomplete clock accepted")
	}
}
