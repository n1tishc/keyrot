// Package simclock is the world's one mapping between real time and simulated time.
//
// Real partner migrations take days or weeks; a demo takes minutes. The world runs on a scaled
// clock: sim = SimEpoch + (real - RealEpoch) * Scale. With Scale 1440, one real minute is one sim
// day. Everything that reasons about partner behaviour (schedules, response times, business
// hours, key ages, SLAs) uses sim time. Everything the gateway records (its log timestamps,
// Defender ban windows) is real time and must be converted with ToSim - in one place, here.
package simclock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Clock maps real time to sim time. The zero value is not usable; use Real() or Load().
type Clock struct {
	RealEpoch time.Time `json:"real_epoch"`
	SimEpoch  time.Time `json:"sim_epoch"`
	Scale     float64   `json:"scale"`

	now func() time.Time // real clock (tests)
}

// Real returns a clock where sim time is real time.
func Real() *Clock {
	t := time.Now().UTC()
	return &Clock{RealEpoch: t, SimEpoch: t, Scale: 1}
}

// New starts a clock now: sim time begins at simStart and runs scale times faster.
func New(simStart time.Time, scale float64) (*Clock, error) {
	if scale < 1 {
		return nil, fmt.Errorf("time scale %v must be >= 1", scale)
	}
	return &Clock{RealEpoch: time.Now().UTC(), SimEpoch: simStart.UTC(), Scale: scale}, nil
}

// Simulated reports whether this is a world clock rather than real time.
func (c *Clock) Simulated() bool { return c.Scale != 1 || !c.SimEpoch.Equal(c.RealEpoch) }

// WithRealNow returns a copy of the clock that reads real time from now (tests).
func (c *Clock) WithRealNow(now func() time.Time) *Clock {
	cp := *c
	cp.now = now
	return &cp
}

func (c *Clock) realNow() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Now is the current sim time.
func (c *Clock) Now() time.Time { return c.ToSim(c.realNow()) }

// ToSim converts a real instant (e.g. a gateway log timestamp) to sim time.
func (c *Clock) ToSim(real time.Time) time.Time {
	d := real.Sub(c.RealEpoch)
	return c.SimEpoch.Add(time.Duration(float64(d) * c.Scale)).UTC()
}

// ToReal converts a sim instant to the real instant it happens at.
func (c *Clock) ToReal(sim time.Time) time.Time {
	d := sim.Sub(c.SimEpoch)
	return c.RealEpoch.Add(time.Duration(float64(d) / c.Scale)).UTC()
}

// RealDuration is how long a sim duration takes in real time.
func (c *Clock) RealDuration(sim time.Duration) time.Duration {
	return time.Duration(float64(sim) / c.Scale)
}

// SimDuration is how much sim time passes during a real duration.
func (c *Clock) SimDuration(real time.Duration) time.Duration {
	return time.Duration(float64(real) * c.Scale)
}

// Sleep blocks for a sim duration (scaled down to real time).
func (c *Clock) Sleep(sim time.Duration) { time.Sleep(c.RealDuration(sim)) }

// Load reads a clock file. A missing file yields the real clock, so tools work outside the world.
func Load(path string) (*Clock, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Real(), nil
	}
	if err != nil {
		return nil, err
	}
	var c Clock
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("clock %s: %w", path, err)
	}
	if c.Scale < 1 || c.RealEpoch.IsZero() || c.SimEpoch.IsZero() {
		return nil, fmt.Errorf("clock %s: needs real_epoch, sim_epoch and scale >= 1", path)
	}
	return &c, nil
}

// Save writes the clock file atomically.
func (c *Clock) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
