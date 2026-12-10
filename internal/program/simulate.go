package program

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
)

// SimOptions describes a synthetic key estate for capacity planning. Nothing is contacted:
// the estate exists only in memory and goes through the same Plan as a live scan.
type SimOptions struct {
	Endpoints   int     // number of key exchanges (endpoints) to generate
	Seed        int64   // same seed, same estate
	CertShare   float64 // fraction of endpoints on FTPS client certificates (the rest are SFTP keys)
	LegacyShare float64 // fraction of SSH keys never rotated (1 to 5 years old)
}

// DefaultSimOptions is a large enterprise estate with a rotation backlog.
func DefaultSimOptions(n int) SimOptions {
	return SimOptions{Endpoints: n, Seed: 42, CertShare: 0.15, LegacyShare: 0.30}
}

// simWindows is the change-window mix: share of vendors, then the window (timezone set per vendor).
var simWindows = []struct {
	share float64
	label string
	w     inventory.Window
}{
	{0.40, "any time", inventory.Window{}},
	{0.35, "weeknights 22:00-02:00", inventory.Window{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "22:00", End: "02:00"}},
	{0.20, "weekend nights 02:00-06:00", inventory.Window{Days: []string{"Sat", "Sun"}, Start: "02:00", End: "06:00"}},
	{0.05, "one night a week (Sun 02:00-04:00)", inventory.Window{Days: []string{"Sun"}, Start: "02:00", End: "04:00"}},
}

var simTimezones = []string{"America/New_York", "America/Chicago", "Europe/London", "Asia/Kolkata"}

// simNotice is the vendor notice mix: share, then notice days (0 = policy default).
var simNotice = []struct {
	share float64
	days  int
}{{0.60, 0}, {0.25, 14}, {0.15, 30}}

// SimAssumptions describes the generated mix for humans, so the output never hides its inputs.
func SimAssumptions(o SimOptions) []string {
	out := []string{fmt.Sprintf("%.0f%% SFTP keys, %.0f%% FTPS client certificates; %.0f%% of SSH keys never rotated (1-5 years old), the rest 0-120 days old; certificates expire between 30 days ago and a year out",
		(1-o.CertShare)*100, o.CertShare*100, o.LegacyShare*100)}
	w := "windows:"
	for i, sw := range simWindows {
		if i > 0 {
			w += ","
		}
		w += fmt.Sprintf(" %.0f%% %s", sw.share*100, sw.label)
	}
	out = append(out, w+" (vendor time zones: New York, Chicago, London, Kolkata)")
	out = append(out, fmt.Sprintf("notice: %.0f%% policy default, %.0f%% 14 days, %.0f%% 30 days; seed %d",
		simNotice[0].share*100, simNotice[1].share*100, simNotice[2].share*100, o.Seed))
	return out
}

// Synthesize builds an in-memory inventory and matching scan observations.
func Synthesize(p inventory.Policy, o SimOptions, now time.Time) (*inventory.Inventory, []audit.EndpointObservation) {
	r := rand.New(rand.NewSource(o.Seed))
	inv := &inventory.Inventory{Policy: p, Endpoints: make([]inventory.Endpoint, 0, o.Endpoints)}
	obs := make([]audit.EndpointObservation, 0, o.Endpoints)
	day := 24 * time.Hour
	for i := 0; i < o.Endpoints; i++ {
		name := fmt.Sprintf("partner-%05d", i+1)
		e := inventory.Endpoint{Name: name, Host: name + ".example", Port: 22, Account: "svc_edt",
			Vendor: fmt.Sprintf("Partner %05d", i+1), Contact: name + "@example.com", Protocol: inventory.ProtocolSFTP}

		w := pickWindow(r.Float64())
		if !w.IsZero() {
			w.Timezone = simTimezones[r.Intn(len(simTimezones))]
		}
		e.RotationWindow = w
		e.NoticeDays = pickNotice(r.Float64())

		key := audit.KeyObservation{Line: 1, Fingerprint: fmt.Sprintf("SHA256:sim-%05d", i+1), Managed: true}
		if r.Float64() < o.CertShare {
			e.Protocol = inventory.ProtocolFTPS
			key.Cert, key.Type = true, "x509-ECDSA-P256"
			key.NotAfter = now.Add(time.Duration(r.Intn(396)-30) * day)
		} else {
			key.Type = "ssh-ed25519"
			age := time.Duration(r.Intn(121)) * day // rotated at some point in the last 120 days
			if r.Float64() < o.LegacyShare {
				age = time.Duration(365+r.Intn(4*365)) * day // never rotated
			}
			key.Created, key.AgeSource = now.Add(-age), audit.AgeFromComment
		}
		inv.Endpoints = append(inv.Endpoints, e)
		obs = append(obs, audit.EndpointObservation{Endpoint: name, Account: e.Account, Keys: []audit.KeyObservation{key}})
	}
	return inv, obs
}

func pickWindow(x float64) inventory.Window {
	for _, sw := range simWindows {
		if x < sw.share {
			w := sw.w
			w.Days = append([]string(nil), sw.w.Days...)
			return w
		}
		x -= sw.share
	}
	return simWindows[len(simWindows)-1].w
}

func pickNotice(x float64) int {
	for _, n := range simNotice {
		if x < n.share {
			return n.days
		}
		x -= n.share
	}
	return simNotice[len(simNotice)-1].days
}

// WeekLoad is the work that lands in one week (Monday 00:00 UTC onwards).
type WeekLoad struct {
	Start     time.Time `json:"week_of"`
	Rotations int       `json:"rotations"`
	Notices   int       `json:"notices"`
}

// LoadSummary is the programme at a glance: statuses and the weekly workload.
type LoadSummary struct {
	Items          int            `json:"endpoints"`
	ByStatus       map[Status]int `json:"by_status"`
	Weeks          []WeekLoad     `json:"weeks"`
	RotationsLater int            `json:"rotations_later"`
	NoticesLater   int            `json:"notices_later"`
	Peak           WeekLoad       `json:"peak_week"`
}

// Summarize buckets planned rotations and notify-by dates into weeks, starting with this week.
func Summarize(items []Item, now time.Time, weeks int) LoadSummary {
	s := LoadSummary{Items: len(items), ByStatus: map[Status]int{}, Weeks: make([]WeekLoad, weeks)}
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	first = first.AddDate(0, 0, -((int(first.Weekday()) + 6) % 7)) // back to Monday
	for i := range s.Weeks {
		s.Weeks[i].Start = first.AddDate(0, 0, 7*i)
	}
	week := func(t time.Time) int {
		if t.Before(first) {
			return 0 // notice deadlines already passed count as this week's work
		}
		return int(t.Sub(first) / (7 * 24 * time.Hour))
	}
	for _, it := range items {
		s.ByStatus[it.Status]++
		if it.Planned.IsZero() {
			continue
		}
		if w := week(it.Planned); w < weeks {
			s.Weeks[w].Rotations++
		} else {
			s.RotationsLater++
		}
		if w := week(it.NotifyBy); w < weeks {
			s.Weeks[w].Notices++
		} else {
			s.NoticesLater++
		}
	}
	for _, w := range s.Weeks {
		if w.Rotations > s.Peak.Rotations {
			s.Peak = w
		}
	}
	return s
}
