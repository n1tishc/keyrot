package main

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/program"
)

func tuiInventory(t *testing.T) *inventory.Inventory {
	t.Helper()
	inv, err := inventory.Parse([]byte(`
policy: {max_key_age_days: 90, vendor_notice_days: 7}
endpoints:
  - {name: vendor-a, host: h, account: u, vendor: Acme, contact: a@x}
  - {name: vendor-d, protocol: ftps, host: h, account: u, vendor: Delta, contact: d@x, password_file: p, trust_exchange: [x]}
`))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func TestBuildRowsJoinsFindingsAndProgramme(t *testing.T) {
	inv := tuiInventory(t)
	due := time.Date(2023, 8, 30, 0, 0, 0, 0, time.UTC)
	rows := buildRows(inv,
		[]audit.Finding{
			{Endpoint: "vendor-a", Severity: audit.SeverityError, Code: "WEAK_KEY_SIZE"},
			{Endpoint: "vendor-a", Severity: audit.SeverityError, Code: "KEY_TOO_OLD"},
			{Endpoint: "vendor-d", Severity: audit.SeverityWarning, Code: "CERT_EXPIRING"},
		},
		[]program.Item{{Endpoint: "vendor-a", Status: program.Overdue, Due: due, Note: "agree an emergency change"}})
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	a, d := rows[0], rows[1]
	if a.Errors != 2 || a.Warnings != 0 || a.Status != "OVERDUE" || !a.Due.Equal(due) || a.Protocol != "sftp" {
		t.Errorf("vendor-a row: %+v", a)
	}
	if d.Errors != 0 || d.Warnings != 1 || d.Status != "" || d.Protocol != "ftps" {
		t.Errorf("vendor-d row: %+v", d)
	}
}

type fakeRunner struct {
	started   []tuiAction
	refreshes int
}

func newFakeModel(t *testing.T) (tuiModel, *fakeRunner) {
	f := &fakeRunner{}
	inv := tuiInventory(t)
	m := newTUIModel(inv,
		func() tea.Msg { f.refreshes++; return refreshMsg{rows: buildRows(inv, nil, nil), at: time.Now()} },
		func(a tuiAction) <-chan tea.Msg {
			f.started = append(f.started, a)
			ch := make(chan tea.Msg, 3)
			ch <- lineMsg("PREFLIGHT ok")
			ch <- doneMsg{}
			close(ch)
			return ch
		})
	nm, _ := m.Update(refreshMsg{rows: buildRows(inv, nil, nil), at: time.Now()})
	return nm.(tuiModel), f
}

func press(m tuiModel, k string) (tuiModel, tea.Cmd) {
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
	return nm.(tuiModel), cmd
}

// pump feeds a stream's messages back into the model until it is idle.
func pump(m tuiModel) tuiModel {
	for i := 0; m.stream != nil && i < 10; i++ {
		nm, _ := m.Update(waitFor(m.stream)())
		m = nm.(tuiModel)
	}
	return m
}

func TestRotateNeedsConfirmationAndRefreshesAfter(t *testing.T) {
	m, f := newFakeModel(t)
	if m.busy != "" {
		t.Fatalf("busy after first refresh: %q", m.busy)
	}

	m, _ = press(m, "R")
	if m.confirm == nil || !strings.Contains(m.View(), "rotate vendor-a (with live traffic)?") {
		t.Fatal("R must ask for confirmation")
	}
	m, _ = press(m, "n")
	if len(f.started) != 0 || m.confirm != nil || !strings.Contains(strings.Join(m.out, "\n"), "cancelled") {
		t.Fatal("any key other than y must cancel without running anything")
	}

	m, _ = press(m, "R")
	m, _ = press(m, "y")
	if len(f.started) != 1 || f.started[0].traffic != "vendor-a" ||
		strings.Join(f.started[0].args, " ") != "rotate --host vendor-a" {
		t.Fatalf("started %+v", f.started)
	}
	if m.busy == "" {
		t.Fatal("model must be busy while the rotation runs")
	}
	m = pump(m)
	out := strings.Join(m.out, "\n")
	if !strings.Contains(out, "PREFLIGHT ok") || !strings.Contains(out, "finished (exit code 0)") {
		t.Fatalf("output pane: %q", out)
	}
	if m.busy != "refreshing" {
		t.Fatalf("a rotation must trigger a refresh, busy=%q", m.busy)
	}
}

func TestActionsAreRefusedWhileBusy(t *testing.T) {
	m, f := newFakeModel(t)
	m, _ = press(m, "j") // select vendor-d
	m, _ = press(m, "d")
	if len(f.started) != 1 || strings.Join(f.started[0].args, " ") != "rotate --host vendor-d --dry-run" {
		t.Fatalf("dry run started %+v", f.started)
	}
	m, _ = press(m, "s")
	m, cmd := press(m, "q")
	if len(f.started) != 1 {
		t.Fatal("a second action must not start while one is running")
	}
	if cmd != nil || !strings.Contains(strings.Join(m.out, "\n"), "wait for it to finish") {
		t.Fatal("q must not quit while an action is running")
	}
	m = pump(m)
	if m.busy != "" {
		t.Fatalf("dry run does not refresh; busy=%q", m.busy)
	}
}

func TestViewHandlesTinyTerminals(t *testing.T) {
	m, _ := newFakeModel(t)
	nm, _ := m.Update(tea.WindowSizeMsg{Width: 10, Height: 5})
	if v := nm.(tuiModel).View(); !strings.Contains(v, "keyrot") {
		t.Fatalf("view: %q", v)
	}
}

func TestLastRunColumnFollowsRotateOutput(t *testing.T) {
	m, _ := newFakeModel(t)
	m.rows[0].Findings = []audit.Finding{{Endpoint: "vendor-a", Severity: audit.SeverityError, Code: "UNKNOWN_KEY", Fingerprint: "SHA256:other"}}
	for _, l := range []string{
		"SUCCESS  vendor-a rotated in 2.251s",
		"  old key  SHA256:old  (revoked, verified rejected)",
		"  new key  SHA256:new  lab/.keys/vendor-a/id",
		"SKIPPED  vendor-d: outside rotation window (Sat,Sun 02:00-06:00 America/Chicago); now Thu 07:54 CST",
	} {
		nm, _ := m.Update(lineMsg(l))
		m = nm.(tuiModel)
	}
	a, d := m.runs["vendor-a"], m.runs["vendor-d"]
	if a.Status != "ROTATED" || a.NewFP != "SHA256:new" {
		t.Errorf("vendor-a: %+v", a)
	}
	if d.Status != "SKIPPED" || !strings.HasPrefix(d.Detail, "outside rotation window") {
		t.Errorf("vendor-d: %+v", d)
	}
	v := m.View()
	for _, want := range []string{"LAST RUN", "ROTATED", "SKIPPED", "not ours: they need a person"} {
		if !strings.Contains(v, want) {
			t.Errorf("view lacks %q", want)
		}
	}
}

func TestLastRunRecordsFailureAndRollback(t *testing.T) {
	runs, cur := map[string]lastRun{}, ""
	for _, l := range []string{
		"FAILED   vendor-a at VERIFY_REVOKED",
		"  error: injected failure (rollback drill) after VERIFY_REVOKED completed",
		"  rollback: OK - server-side trust (authorized_keys / partner trust list) and client credential restored and verified",
		"transfers: 59 ok, 0 failed",
	} {
		noteResult(runs, &cur, l, time.Now())
	}
	r := runs["vendor-a"]
	if r.Status != "ROLLED BACK" || !strings.Contains(r.Detail, "at VERIFY_REVOKED") || !strings.Contains(r.Detail, "injected failure") {
		t.Errorf("got %+v", r)
	}
	if len(runs) != 1 {
		t.Errorf("unexpected entries: %+v", runs)
	}
}
