package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A gateway-only inventory must not let the endpoint commands "pass": `audit` would scan nothing
// and report clean while the gateway has violations.
func TestEndpointCommandsRefuseGatewayOnlyInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(path, []byte(`
gateways:
  - {name: gw, api_url: "http://127.0.0.1:1", api_key_file: k}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"audit"}, {"scan", "--all"}, {"rotate", "--all", "--dry-run"}, {"program"}, {"report"}} {
		root := newRootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append([]string{"-i", path}, args...))
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "keyrot gateway audit") {
			t.Errorf("%v: want a refusal pointing at `keyrot gateway audit`, got %v\n%s", args, err, out.String())
		}
	}
}
