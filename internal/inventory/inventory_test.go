package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validYAML = `
settings:
  keys_dir: keys
endpoints:
  - name: vendor-a
    host: localhost
    port: 2221
    account: svc_edt
    vendor: Acme
  - name: vendor-b
    host: sftp.example.com
    account: svc_edt
`

func TestParseValid(t *testing.T) {
	inv, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Endpoints) != 2 {
		t.Fatalf("endpoints = %d", len(inv.Endpoints))
	}
	b, err := inv.Endpoint("vendor-b")
	if err != nil {
		t.Fatal(err)
	}
	if b.Port != 22 || b.Addr() != "sftp.example.com:22" {
		t.Errorf("default port not applied: %+v", b)
	}
	if inv.Settings.KnownHosts != filepath.Join("keys", "known_hosts") {
		t.Errorf("known_hosts default = %q", inv.Settings.KnownHosts)
	}
	if _, err := inv.Endpoint("nope"); err == nil {
		t.Error("expected error for unknown endpoint")
	}
}

func TestParseRejectsBadInventories(t *testing.T) {
	cases := map[string]string{
		"no endpoints":   "endpoints: []\n",
		"missing host":   "endpoints:\n  - {name: a, account: u}\n",
		"missing acct":   "endpoints:\n  - {name: a, host: h}\n",
		"duplicate name": "endpoints:\n  - {name: a, host: h, account: u}\n  - {name: a, host: h2, account: u}\n",
		"bad port":       "endpoints:\n  - {name: a, host: h, account: u, port: 70000}\n",
		"unknown field":  "endpoints:\n  - {name: a, host: h, account: u, prot: 22}\n",
		"bad backend":    "endpoints:\n  - {name: a, host: h, account: u, backend: ftp}\n",
		"aws no server":  "endpoints:\n  - {name: a, host: h, account: u, backend: aws-transfer, aws_transfer: {region: us-east-1}}\n",
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestLoadResolvesPathsRelativeToFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "inv.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := inv.Endpoint("vendor-a")
	want := filepath.Join(dir, "keys", "vendor-a.current")
	// macOS TempDir may be behind a /private symlink; compare suffixes.
	if got := inv.CurrentKeyPath(e); !strings.HasSuffix(got, strings.TrimPrefix(want, "/private")) {
		t.Errorf("CurrentKeyPath = %s, want %s", got, want)
	}
}
