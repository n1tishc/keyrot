//go:build world

package world

import (
	"context"
	"path/filepath"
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
