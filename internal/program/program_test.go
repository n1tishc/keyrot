package program

import (
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
)

// Wednesday 2026-12-02 12:00 UTC.
var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func testInventory(t *testing.T) *inventory.Inventory {
	t.Helper()
	inv, err := inventory.Parse([]byte(`
policy:
  max_key_age_days: 90
  rotation_due_warning_days: 14
  cert_expiry_warning_days: 30
  vendor_notice_days: 7
endpoints:
  - {name: anytime, host: h, account: u, vendor: A, contact: a@x}
  - name: weekend-bank
    host: h
    account: u
    vendor: Bank
    contact: b@x
    notice_days: 14
    rotation_window: {days: [Sat, Sun], start: "02:00", end: "06:00", timezone: America/Chicago}
  - {name: ftps, protocol: ftps, host: h, account: u, vendor: D, contact: d@x, password_file: p, trust_exchange: [x]}
  - {name: broken, host: h, account: u, vendor: C, contact: c@x}
`))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func key(createdDaysAgo int) audit.KeyObservation {
	return audit.KeyObservation{Fingerprint: "SHA256:k", Managed: true, Created: now.AddDate(0, 0, -createdDaysAgo)}
}

func byName(items []Item) map[string]Item {
	m := map[string]Item{}
	for _, it := range items {
		m[it.Endpoint] = it
	}
	return m
}

func TestPlan(t *testing.T) {
	inv := testInventory(t)
	cert := audit.KeyObservation{Fingerprint: "SHA256:c", Managed: true, Cert: true, NotAfter: now.AddDate(0, 0, 20)}
	obs := []audit.EndpointObservation{
		{Endpoint: "anytime", Keys: []audit.KeyObservation{key(100)}},     // overdue by 10 days
		{Endpoint: "weekend-bank", Keys: []audit.KeyObservation{key(80)}}, // due in 10 days, needs 14 days notice
		{Endpoint: "ftps", Keys: []audit.KeyObservation{cert}},            // expires in 20 days, 7 days notice
		{Endpoint: "broken", ScanError: "x", ErrorKind: "AUTH_FAILED"},
	}
	got := byName(Plan(inv.Policy, inv, obs, now, 30*24*time.Hour))

	if it := got["anytime"]; it.Status != Overdue || !strings.Contains(it.Note, "emergency") {
		t.Errorf("anytime: %+v", it)
	}
	bank := got["weekend-bank"]
	if bank.Status != AtRisk {
		t.Errorf("weekend-bank: status %s, want AT_RISK (due in 10 days, 14 days notice)", bank.Status)
	}
	if bank.Planned.Weekday() != time.Saturday && bank.Planned.In(mustLoc(t, "America/Chicago")).Weekday() != time.Saturday {
		t.Errorf("weekend-bank: planned %s is not inside the weekend window", bank.Planned)
	}
	if ok, _ := inv.Endpoints[1].RotationWindow.Allows(bank.Planned); !ok {
		t.Errorf("planned time %s is outside the vendor's window", bank.Planned)
	}
	ftps := got["ftps"]
	if ftps.Status != NotifyNow || ftps.DueSource != "certificate expiry" || ftps.Credential != "client certificate" {
		t.Errorf("ftps: %+v", ftps)
	}
	if !ftps.Planned.Equal(now.AddDate(0, 0, 7).Add(time.Hour)) || !ftps.NotifyBy.Equal(now.Add(time.Hour)) {
		t.Errorf("ftps: planned %s notify %s; want exactly the notice period from now", ftps.Planned, ftps.NotifyBy)
	}
	if !strings.Contains(ftps.VendorAction, "trust our new client certificate") {
		t.Errorf("ftps vendor action: %s", ftps.VendorAction)
	}
	if got["broken"].Status != Unreachable {
		t.Errorf("broken: %+v", got["broken"])
	}
	if !NeedsAttention(Plan(inv.Policy, inv, obs, now, 30*24*time.Hour)) {
		t.Error("overdue/at-risk items must need attention")
	}
}

func TestPlanHealthyKeyIsScheduledOrOK(t *testing.T) {
	inv := testInventory(t)
	soon := byName(Plan(inv.Policy, inv, []audit.EndpointObservation{{Endpoint: "anytime", Keys: []audit.KeyObservation{key(60)}}}, now, 30*24*time.Hour))
	// due in 30 days -> aim for due-14 = 16 days out; notice 7 days -> notify 9 days out
	if it := soon["anytime"]; it.Status != Scheduled || !it.Planned.Equal(now.AddDate(0, 0, 16).Add(time.Hour)) || !it.NotifyBy.Equal(now.AddDate(0, 0, 9).Add(time.Hour)) {
		t.Errorf("got %+v", it)
	}
	fresh := byName(Plan(inv.Policy, inv, []audit.EndpointObservation{{Endpoint: "anytime", Keys: []audit.KeyObservation{key(1)}}}, now, 30*24*time.Hour))
	if fresh["anytime"].Status != NotDue {
		t.Errorf("fresh key: %+v", fresh["anytime"])
	}
}

func TestNoticeAndICS(t *testing.T) {
	inv := testInventory(t)
	items := Plan(inv.Policy, inv, []audit.EndpointObservation{{Endpoint: "weekend-bank", Keys: []audit.KeyObservation{key(60)}}}, now, 60*24*time.Hour)
	n := Notice(items[0], "EDT platform team <edt@example.com>")
	for _, want := range []string{"Subject: [Planned change]", "To: b@x", "SHA256:k", "Sat,Sun 02:00-06:00 America/Chicago", "rolled back automatically"} {
		if !strings.Contains(n, want) {
			t.Errorf("notice lacks %q:\n%s", want, n)
		}
	}
	ics := string(ICS(items, now))
	for _, want := range []string{"BEGIN:VCALENDAR\r\n", "BEGIN:VEVENT", "UID:keyrot-weekend-bank-", "TRIGGER:-PT336H", "END:VCALENDAR\r\n"} {
		if !strings.Contains(ics, want) {
			t.Errorf("ics lacks %q:\n%s", want, ics)
		}
	}
	for _, line := range strings.Split(ics, "\r\n") {
		if len(line) > 75 {
			t.Errorf("unfolded line (%d octets): %s", len(line), line)
		}
	}
}

func mustLoc(t *testing.T, name string) *time.Location {
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
