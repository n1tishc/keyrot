// Package program plans a vendor key/certificate rotation program: for every managed credential,
// when it is due, the first rotation window that respects the vendor's notice period, when the
// vendor must be notified, and what (if anything) the vendor has to do.
//
// Plan is a pure function of (policy, inventory, observations, clock), like audit.Evaluate.
package program

import (
	"fmt"
	"sort"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
)

// Status of one endpoint in the program, most urgent first.
type Status string

const (
	Overdue     Status = "OVERDUE"     // past due today
	AtRisk      Status = "AT_RISK"     // the first window that respects the notice period is after the due date
	NotifyNow   Status = "NOTIFY_NOW"  // the notice for the planned window must go out within 24 hours
	Scheduled   Status = "SCHEDULED"   // planned within the horizon, notice not due yet
	NotDue      Status = "OK"          // nothing to plan within the horizon
	Unreachable Status = "UNREACHABLE" // no scan data: fix the scan first
)

var order = map[Status]int{Overdue: 0, AtRisk: 1, Unreachable: 2, NotifyNow: 3, Scheduled: 4, NotDue: 5}

// Item is the plan for one endpoint.
type Item struct {
	Endpoint     string    `json:"endpoint"`
	Vendor       string    `json:"vendor"`
	Contact      string    `json:"contact"`
	Protocol     string    `json:"protocol"`
	Backend      string    `json:"backend"`
	Credential   string    `json:"credential"` // "ssh key" or "client certificate"
	Fingerprint  string    `json:"fingerprint,omitempty"`
	Due          time.Time `json:"due"`
	DueSource    string    `json:"due_source"` // "max_key_age_days" or "certificate expiry"
	Window       string    `json:"window"`
	NoticeDays   int       `json:"notice_days"`
	NotifyBy     time.Time `json:"notify_by"`
	Planned      time.Time `json:"planned"`
	PlannedEnd   time.Time `json:"planned_end,omitempty"`
	Status       Status    `json:"status"`
	VendorAction string    `json:"vendor_action"`
	Note         string    `json:"note,omitempty"`
}

// Plan builds the program. horizon limits what counts as "scheduled" (later = OK).
func Plan(p inventory.Policy, inv *inventory.Inventory, obs []audit.EndpointObservation, now time.Time, horizon time.Duration) []Item {
	// Index once: a lookup per observation is O(n²) and took most of the time at 17,000 endpoints.
	byName := make(map[string]int, len(inv.Endpoints))
	for i := range inv.Endpoints {
		if _, dup := byName[inv.Endpoints[i].Name]; !dup {
			byName[inv.Endpoints[i].Name] = i
		}
	}
	var out []Item
	for _, o := range obs {
		idx, ok := byName[o.Endpoint]
		if !ok {
			continue
		}
		e := inv.Endpoints[idx]
		it := Item{Endpoint: e.Name, Vendor: e.Vendor, Contact: e.Contact, Protocol: e.Protocol, Backend: e.Backend,
			Window: e.RotationWindow.String(), NoticeDays: p.VendorNoticeDays, VendorAction: vendorAction(e)}
		if e.NoticeDays > 0 {
			it.NoticeDays = e.NoticeDays
		}
		it.Credential = "ssh key"
		if e.IsCert() {
			it.Credential = "client certificate"
		}
		if o.ScanError != "" {
			it.Status, it.Note = Unreachable, o.ErrorKind+": fix before scheduling (keyrot audit)"
			out = append(out, it)
			continue
		}
		var managed *audit.KeyObservation
		for i := range o.Keys {
			if o.Keys[i].Managed {
				managed = &o.Keys[i]
			}
		}
		if managed == nil {
			it.Status, it.Note = Unreachable, "no current credential found on the endpoint"
			out = append(out, it)
			continue
		}
		it.Fingerprint = managed.Fingerprint
		warn := time.Duration(p.RotationDueWarningDays) * 24 * time.Hour
		if managed.Cert {
			it.Due, it.DueSource = managed.NotAfter, "certificate expiry"
			warn = time.Duration(p.CertExpiryWarningDays) * 24 * time.Hour
		} else {
			it.Due, it.DueSource = managed.Created.AddDate(0, 0, p.MaxKeyAgeDays), "max_key_age_days"
		}

		// Aim for the first window inside the warning horizon before the due date, but never
		// earlier than the vendor's notice period allows.
		notice := time.Duration(it.NoticeDays) * 24 * time.Hour
		earliest := it.Due.Add(-warn)
		if min := now.Add(notice); earliest.Before(min) {
			earliest = min
		}
		if e.RotationWindow.IsZero() { // "any time": propose a round hour, not 17:24:31
			earliest = earliest.Truncate(time.Hour).Add(time.Hour)
		}
		start, end, err := e.RotationWindow.NextOpening(earliest)
		if err != nil {
			it.Status, it.Note = Unreachable, err.Error()
			out = append(out, it)
			continue
		}
		it.Planned, it.PlannedEnd, it.NotifyBy = start, end, start.Add(-notice)

		switch {
		case !it.Due.After(now):
			it.Status = Overdue
			it.Note = fmt.Sprintf("due %s; the next window with full notice is %s. Agree an emergency change with the vendor (keyrot rotate --force)",
				it.Due.Format(time.DateOnly), it.Planned.Format(time.DateOnly))
		case it.Planned.After(it.Due):
			it.Status = AtRisk
			it.Note = fmt.Sprintf("the first window after %d days' notice (%s) is after the due date (%s): ask the vendor for an earlier window or shorter notice",
				it.NoticeDays, it.Planned.Format(time.DateOnly), it.Due.Format(time.DateOnly))
		case it.NotifyBy.Before(now.Add(24 * time.Hour)): // the notice has to go out today
			it.Status = NotifyNow
		case it.Planned.Before(now.Add(horizon)):
			it.Status = Scheduled
		default:
			it.Status = NotDue
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if order[out[i].Status] != order[out[j].Status] {
			return order[out[i].Status] < order[out[j].Status]
		}
		return out[i].Planned.Before(out[j].Planned)
	})
	return out
}

// NeedsAttention reports whether any item is overdue, at risk or unplannable.
func NeedsAttention(items []Item) bool {
	for _, it := range items {
		if it.Status == Overdue || it.Status == AtRisk || it.Status == Unreachable {
			return true
		}
	}
	return false
}

// vendorAction says what the counterparty has to do, which depends on who controls the trust.
func vendorAction(e inventory.Endpoint) string {
	switch {
	case e.Backend == inventory.BackendSSM:
		return "none (our own server; keyrot changes authorized_keys through AWS Systems Manager)"
	case e.Backend == inventory.BackendAWSTransfer:
		return "none (our AWS Transfer Family server; keyrot changes the user's keys through the AWS API)"
	case e.IsCert():
		return "trust our new client certificate alongside the current one for the window, then remove the old one " +
			"(keyrot drives both changes through the agreed trust_exchange channel and verifies them); have an engineer reachable during the window"
	default:
		return "none: we update our own authorized_keys on your server. Please don't change the account or its ~/.ssh during the window"
	}
}
