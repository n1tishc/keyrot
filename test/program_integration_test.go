//go:build integration

package test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The seeded lab produces every interesting programme status, independent of the day it runs:
// vendor-a's key is years old, vendor-b is due in 10 days but its bank needs 14 days' notice,
// vendor-d's certificate expires in 20 days, vendor-c is fresh.
func TestProgramPlansSeededLab(t *testing.T) {
	resetLab(t)
	dir := t.TempDir()
	r := keyrot(t, "program", "--json", "--notices", filepath.Join(dir, "notices"), "--ics", filepath.Join(dir, "plan.ics"))
	if r.code != 2 {
		t.Fatalf("program exit = %d, want 2 (needs attention)\n%s%s", r.code, r.stdout, r.stderr)
	}
	var items []struct {
		Endpoint string `json:"endpoint"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &items); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Endpoint] = it.Status
	}
	want := map[string]string{"vendor-a": "OVERDUE", "vendor-b": "AT_RISK", "vendor-c": "OK", "vendor-d": "NOTIFY_NOW"}
	for ep, st := range want {
		if got[ep] != st {
			t.Errorf("%s: %s, want %s (all: %v)", ep, got[ep], st, got)
		}
	}
	notice, err := os.ReadFile(filepath.Join(dir, "notices", "vendor-d.txt"))
	if err != nil || !strings.Contains(string(notice), "trust our new client certificate") {
		t.Errorf("vendor-d notice: %v\n%s", err, notice)
	}
	if _, err := os.Stat(filepath.Join(dir, "notices", "vendor-c.txt")); !os.IsNotExist(err) {
		t.Error("no notice should be drafted for an endpoint that is not due")
	}
	ics, _ := os.ReadFile(filepath.Join(dir, "plan.ics"))
	if strings.Count(string(ics), "BEGIN:VEVENT") != 3 {
		t.Errorf("calendar should hold the 3 planned rotations:\n%s", ics)
	}
}
