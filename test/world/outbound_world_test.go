//go:build world

package world

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

var vendorPorts = map[string]string{"atlas": "127.0.0.1:2501", "bering": "127.0.0.1:2502", "corvid": "127.0.0.1:2503"}

// TestOurJobsReachEveryVendor: our scheduled transfers get through to every vendor with the
// seeded key, and keyrot can log in through the egress with the same key: every vendor accepts
// our account only from the egress IP, so this also proves keyrot's logins leave from there.
func TestOurJobsReachEveryVendor(t *testing.T) {
	reseed(t)
	logPath := filepath.Join(worldDir, ".state", "outbound", "transfers.jsonl")
	waitFor(t, 30*time.Second, "a transfer to every vendor", func() bool {
		ts, _ := outlog.Read(logPath)
		seen := map[string]bool{}
		for _, tr := range ts {
			if tr.OK {
				seen[tr.Endpoint] = true
			}
		}
		return len(seen) == len(vendorPorts)
	})
	ts, err := outlog.Read(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range ts {
		if !tr.OK {
			t.Errorf("our transfer failed: %+v", tr)
		}
	}
	accounts := map[string]string{"atlas": "acme", "bering": "acme-edi", "corvid": "acme"}
	for vendor, addr := range vendorPorts {
		s, _, err := sshx.LoadSigner(filepath.Join(worldDir, ".state", "keys", vendor+".current"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := sshx.Dial(context.Background(), sshx.DialConfig{Addr: addr, User: accounts[vendor], Signer: s,
			KnownHosts: filepath.Join(worldDir, ".state", "known_hosts")})
		if err != nil {
			t.Errorf("%s: keyrot's login through the egress: %v", vendor, err)
			continue
		}
		c.Close()
	}
}

// TestVendorEndpointsAreVendorManaged: keyrot audits our keys on the vendors from its own key
// store (no access to the vendors' key lists), and refuses to rotate them itself.
func TestVendorEndpointsAreVendorManaged(t *testing.T) {
	reseed(t) // the seeded keys: after a campaign every key is fresh and audit finds nothing
	out, code := keyrot(t, "audit", "--json")
	if code != 2 {
		t.Fatalf("audit exit %d (want 2: seeded violations)\n%s", code, out)
	}
	for _, want := range []string{`"endpoint": "atlas"`, "WEAK_KEY_SIZE", `"endpoint": "bering"`, "KEY_TOO_OLD"} {
		if !strings.Contains(out, want) {
			t.Errorf("audit misses %s", want)
		}
	}
	if strings.Contains(out, `"endpoint": "corvid"`) {
		t.Error("corvid's key is fine, but audit flags it")
	}
	out, code = keyrot(t, "rotate", "--host", "atlas")
	if code == 0 || !strings.Contains(out, "vendor-managed") {
		t.Fatalf("rotate on a vendor-managed endpoint: exit %d\n%s", code, out)
	}
}
