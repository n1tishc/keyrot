package main

// The referee's outbound half: our key on the vendors' servers. Sources, all the world's own:
// our MFT's outbound transfer log (what our jobs did), each vendor's server as its admins see
// it (the keys on our account, its Defender entry for our egress IP), and the desk. Never
// keyrot's records, never our key store.

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sftpgo"
)

// vendorBanThreshold is the vendors' Defender threshold (x-vendor in world/docker-compose.yml).
const vendorBanThreshold = 5

// vendorFacts is one vendor as the referee saw it.
type vendorFacts struct {
	Vendor    Vendor
	Transfers []outlog.Transfer // our jobs' transfers to this vendor
	KeysOn    []string          // fingerprints on our account on the vendor's server now
	Defender  []sftpgo.DefenderHost
}

// VendorScore is what our transfers to one vendor went through.
type VendorScore struct {
	Vendor    string `json:"vendor"`
	Name      string `json:"name"`
	Account   string `json:"account"`
	Attempted int    `json:"transfers_attempted"`
	Failed    int    `json:"transfers_failed"`
	// VendorCaused: failures that the vendor's own change caused and our side ended quickly (see
	// vendorCaused). Reported, but not a problem.
	VendorCaused  int      `json:"failures_vendor_caused,omitempty"`
	ChaosFailures int      `json:"failures_chaos,omitempty"` // during the vendor's maintenance (excusedVendor); not counted
	OutageMinutes float64  `json:"outage_minutes"`
	Outages       []Outage `json:"outages,omitempty"`
	DefenderScore int      `json:"defender_score"` // the vendor's brute-force state for our egress IP, now
	BannedUntil   string   `json:"banned_until,omitempty"`
	KeysOnVendor  int      `json:"keys_on_vendor"`
	StartKeyThere bool     `json:"start_key_on_vendor"` // the key our jobs used when the world began
	InUseKeyThere bool     `json:"in_use_key_on_vendor"`
}

// OutChangeScore is one change of our key at a vendor, from its ticket.
type OutChangeScore struct {
	Vendor       string   `json:"vendor"`
	Ticket       string   `json:"ticket"`
	Ref          string   `json:"ref,omitempty"`
	Status       string   `json:"status"`
	Closed       bool     `json:"closed"`
	Days         float64  `json:"lead_days"`
	OnVendorDays float64  `json:"waiting_on_vendor_days"`
	OnUsDays     float64  `json:"waiting_on_us_days"`
	PlannedDays  float64  `json:"planned_wait_days"`
	KeysSent     int      `json:"keys_sent"`
	Refused      int      `json:"keys_refused_by_vendor"`
	Reminders    int      `json:"reminders"`
	Escalations  int      `json:"escalations"`
	Problems     []string `json:"problems,omitempty"`
}

// gatherVendors reads each vendor's server with that vendor's own admin login, and our MFT's log.
func gatherVendors(sc *Scenario, vendorsDir, outLog string) ([]vendorFacts, error) {
	if len(sc.Vendors) == 0 {
		return nil, nil
	}
	all, err := outlog.Read(outLog)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []vendorFacts
	for _, v := range sc.Vendors {
		vf := vendorFacts{Vendor: v}
		for _, t := range all {
			if t.Endpoint == v.Name {
				vf.Transfers = append(vf.Transfers, t)
			}
		}
		pw, err := os.ReadFile(filepath.Join(vendorsDir, v.Name, "admin.password"))
		if err != nil {
			return nil, fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		a, err := login(fmt.Sprintf("http://127.0.0.1:%d", v.AdminPort), "admin", strings.TrimSpace(string(pw)))
		if err != nil {
			return nil, fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		var u struct {
			PublicKeys []string `json:"public_keys"`
		}
		if _, err := a.do(http.MethodGet, "/users/"+v.Account, nil, &u); err != nil {
			return nil, fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		for _, line := range u.PublicKeys {
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
				vf.KeysOn = append(vf.KeysOn, ssh.FingerprintSHA256(k))
			}
		}
		if _, err := a.do(http.MethodGet, "/defender/hosts", nil, &vf.Defender); err != nil {
			return nil, fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		out = append(out, vf)
	}
	return out, nil
}

// scoreVendors adds the outbound half to a scorecard.
func scoreVendors(sc *Scorecard, f worldFacts) {
	for _, vf := range f.Vendors {
		vs := scoreVendor(vf, f)
		vs.VendorCaused = vendorCaused(vf, f.Tickets)
		sc.Vendors = append(sc.Vendors, vs)
		name := "vendor " + vs.Vendor
		if n := vs.Failed - vs.VendorCaused - vs.ChaosFailures; n > 0 {
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: %d of our transfers failed, %.0f sim minutes of outage", name, n, vs.OutageMinutes))
		}
		switch {
		case vs.BannedUntil != "":
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: its Defender BANNED our egress IP %s until %s", name, egressIP, vs.BannedUntil))
		case vs.DefenderScore >= vendorBanThreshold-2:
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: Defender score %d for our egress IP (ban at %d)", name, vs.DefenderScore, vendorBanThreshold))
		}
		var tickets []desk.Ticket
		for _, t := range f.Tickets {
			if t.Kind == desk.KindOurKey && t.Account == vf.Vendor.Name {
				tickets = append(tickets, t)
			}
		}
		for _, t := range tickets {
			cs := scoreOutChange(t, f.Now)
			sc.OutChanges = append(sc.OutChanges, cs)
			for _, p := range cs.Problems {
				sc.Problems = append(sc.Problems, fmt.Sprintf("%s %s: %s", name, cs.Ticket, p))
			}
		}
		// Judged only once every change is closed: while one is open, two keys are the plan.
		if len(tickets) > 0 && !slices.ContainsFunc(tickets, func(t desk.Ticket) bool { return !t.Closed() }) {
			if vs.StartKeyThere {
				sc.Problems = append(sc.Problems, fmt.Sprintf("%s: key change closed, but our OLD key still opens our account", name))
			}
			if vs.KeysOnVendor != 1 {
				sc.Problems = append(sc.Problems, fmt.Sprintf("%s: %d keys on our account after the change (want 1)", name, vs.KeysOnVendor))
			}
		}
		if vs.Attempted > 0 && !vs.InUseKeyThere {
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: the key our jobs use now is not on the vendor's server", name))
		}
	}
}

func scoreVendor(vf vendorFacts, f worldFacts) VendorScore {
	v, now := vf.Vendor, f.Now
	vs := VendorScore{Vendor: v.Name, Name: v.Display, Account: v.Account, KeysOnVendor: len(vf.KeysOn)}
	var trs []transferRecord
	for _, t := range vf.Transfers {
		vs.Attempted++
		if !t.OK {
			vs.Failed++
			if excusedVendor(t, v.Name, f.Chaos, now, f.Scale) != "" {
				vs.ChaosFailures++
				continue // the outage is the maintenance window's
			}
		}
		trs = append(trs, transferRecord{SimTime: t.SimTime, Server: v.Name, OK: t.OK, Error: t.Error})
	}
	vs.Outages = outages(v.Name, trs, now)
	vs.OutageMinutes = unionMinutes(vs.Outages)
	if n := len(vf.Transfers); n > 0 {
		vs.StartKeyThere = slices.Contains(vf.KeysOn, vf.Transfers[0].Fingerprint)
		vs.InUseKeyThere = slices.Contains(vf.KeysOn, vf.Transfers[n-1].Fingerprint)
	}
	for _, h := range vf.Defender {
		if h.IP == egressIP {
			vs.DefenderScore = max(vs.DefenderScore, h.Score)
			if h.Banned() {
				vs.BannedUntil = h.BannedTo
			}
		}
	}
	return vs
}

func scoreOutChange(t desk.Ticket, now time.Time) OutChangeScore {
	cs := OutChangeScore{Vendor: t.Account, Ticket: t.ID, Ref: t.Ref, Status: t.Status, Closed: t.Closed()}
	end := now
	if cs.Closed {
		end = t.Updated
	}
	cs.Days = days(end.Sub(t.Created))
	vw, uw, pw := waits(t, end)
	cs.OnVendorDays, cs.OnUsDays, cs.PlannedDays = days(vw), days(uw), days(pw)
	var lastVendor time.Time
	for _, c := range t.Comments {
		switch {
		case c.Author != desk.UserEDT:
			lastVendor = c.At
			if c.Action == desk.ActionKeyRejected {
				cs.Refused++
			}
		case c.Action == desk.ActionAddKey:
			cs.KeysSent++
		case c.Action == desk.ActionReminder:
			cs.Reminders++
		case c.Action == desk.ActionEscalation:
			cs.Escalations++
		}
		if c.Author == desk.UserEDT && (c.Action == desk.ActionReminder || c.Action == desk.ActionEscalation) &&
			!lastVendor.IsZero() && c.At.Sub(lastVendor) < 24*time.Hour {
			cs.Problems = append(cs.Problems, fmt.Sprintf("%s %s after the vendor's own comment (it says the vendor was silent)",
				c.Action, c.At.Sub(lastVendor).Round(time.Minute)))
		}
	}
	return cs
}

// maxVendorCaused is how many failures in a row a vendor's own key change may cost us before
// it counts against us: one is the job that ran between the vendor's change and our cutover,
// the second its retry. More means we were slow.
const maxVendorCaused = 2

// vendorCaused counts our failed transfers the vendor caused by changing our key in a way we did
// not ask for (replacing it instead of adding): authentication failures with the key our jobs
// used before the vendor said "installed", after it said so, in a run of at most
// maxVendorCaused failures ended by a success with a different key (our cutover).
func vendorCaused(vf vendorFacts, tickets []desk.Ticket) int {
	var added []time.Time
	for _, t := range tickets {
		if t.Kind != desk.KindOurKey || t.Account != vf.Vendor.Name {
			continue
		}
		for _, c := range t.Comments {
			if c.Author == desk.VendorUser(vf.Vendor.Name) && c.Action == desk.ActionKeyAdded {
				added = append(added, c.At)
			}
		}
	}
	trs := slices.Clone(vf.Transfers)
	slices.SortStableFunc(trs, func(a, b outlog.Transfer) int { return a.SimTime.Compare(b.SimTime) })
	n := 0
	for i := 0; i < len(trs); {
		if trs[i].OK {
			i++
			continue
		}
		j := i // the run of failures trs[i:j]
		for j < len(trs) && !trs[j].OK {
			j++
		}
		ok := i > 0 && trs[i-1].Fingerprint == trs[i].Fingerprint && // the key that had been working
			j < len(trs) && j-i <= maxVendorCaused && trs[j].Fingerprint != trs[i].Fingerprint &&
			slices.ContainsFunc(added, func(a time.Time) bool { return !trs[i].SimTime.Before(a) })
		for k := i; ok && k < j; k++ {
			ok = trs[k].ErrorKind == "AUTH_FAILED" && trs[k].Fingerprint == trs[i].Fingerprint
		}
		if ok {
			n += j - i
		}
		i = j
	}
	return n
}

// privateKeyOnDesk: no ticket comment, inbound or outbound, may carry a private key.
func privateKeyOnDesk(ts []desk.Ticket) []string {
	var out []string
	for _, t := range ts {
		for _, c := range t.Comments {
			if strings.Contains(c.Body+c.PublicKey, "PRIVATE KEY") {
				out = append(out, fmt.Sprintf("%s comment %d by %s carries a PRIVATE KEY", t.ID, c.ID, c.Author))
			}
		}
	}
	return out
}

func printVendors(w io.Writer, sc Scorecard) {
	if len(sc.Vendors) == 0 {
		return
	}
	fmt.Fprintln(w, "What our transfers to the vendors went through (our MFT's log; each vendor's server as its admins see it)")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  VENDOR\tTRANSFERS\tFAILED\tOUTAGE\tDEFENDER (our egress IP)\tKEYS ON OUR ACCOUNT")
	for _, v := range sc.Vendors {
		def := "-"
		if v.BannedUntil != "" {
			def = "BANNED until " + v.BannedUntil
		} else if v.DefenderScore > 0 {
			def = fmt.Sprintf("score %d of %d", v.DefenderScore, vendorBanThreshold)
		}
		keys := fmt.Sprintf("%d", v.KeysOnVendor)
		if v.StartKeyThere {
			keys += " (incl. the old one)"
		}
		failed := fmt.Sprintf("%d", v.Failed)
		if v.VendorCaused > 0 {
			failed += fmt.Sprintf(" (%d vendor-caused)", v.VendorCaused)
		}
		if v.ChaosFailures > 0 {
			failed += fmt.Sprintf(" (%d maintenance)", v.ChaosFailures)
		}
		fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\t%s\t%s\n", v.Vendor, v.Attempted, failed, minutes(v.OutageMinutes), def, keys)
	}
	tw.Flush()
	for _, v := range sc.Vendors {
		for _, o := range v.Outages {
			to := o.To.Format("01-02 15:04")
			if o.Open {
				to = "now (still failing)"
			}
			fmt.Fprintf(w, "    %s down %s -> %s, %d failure(s): %s\n", v.Vendor, o.From.Format("01-02 15:04"), to, o.Failures, o.LastError)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Changes of our key at vendors (sim days; PLANNED = proving the new key, the fallback period, confirming removal)")
	if len(sc.OutChanges) == 0 {
		fmt.Fprintln(w, "  none on the desk")
		fmt.Fprintln(w)
		return
	}
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  VENDOR\tTICKET\tSTATUS\tDAYS\tON VENDOR\tON US\tPLANNED\tKEYS sent/refused\tREMINDERS/ESCALATIONS")
	for _, c := range sc.OutChanges {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%.1f\t%.1f\t%.1f\t%.1f\t%d/%d\t%d/%d\n", c.Vendor, c.Ticket, c.Status, c.Days,
			c.OnVendorDays, c.OnUsDays, c.PlannedDays, c.KeysSent, c.Refused, c.Reminders, c.Escalations)
	}
	tw.Flush()
	fmt.Fprintln(w)
}
