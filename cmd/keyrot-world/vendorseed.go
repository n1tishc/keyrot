package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/simclock"
)

// egressIP is our side's one way out to the vendors: every vendor allow-lists it.
const egressIP = "172.30.0.30"

// vendorSeedConfig: where the outbound side of the world lives.
type vendorSeedConfig struct {
	vendorsDir string // world/.vendors: each vendor's admin password and host keys (vendor side)
	keysDir    string // OUR key store (keyrot's keys_dir): <name>.current -> <name>/<key>
	knownHosts string // OUR known_hosts: the vendors' host keys, as given at onboarding
	outLog     string // our outbound transfer log (emptied: a new world has no history)
}

// seedVendors plays history on the outbound side: years ago someone at our company made a key
// for each vendor and sent them the public half, and the vendors' admins installed it. Now each
// vendor's server has our account with that key, and we have the vendor's host key on file.
func seedVendors(sc *Scenario, clock *simclock.Clock, cfg vendorSeedConfig) error {
	if len(sc.Vendors) == 0 {
		return nil
	}
	if err := os.MkdirAll(cfg.keysDir, 0o700); err != nil {
		return err
	}
	var known []string
	for _, v := range sc.Vendors {
		vdir := filepath.Join(cfg.vendorsDir, v.Name)
		_ = os.Remove(filepath.Join(vdir, "state.json")) // the vendor's people forget the old world
		pw, err := os.ReadFile(filepath.Join(vdir, "admin.password"))
		if err != nil {
			return fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		a, err := login(fmt.Sprintf("http://127.0.0.1:%d", v.AdminPort), "admin", strings.TrimSpace(string(pw)))
		if err != nil {
			return fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		if err := a.deleteAllUsers(); err != nil {
			return fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		if err := a.clearDefender(); err != nil {
			return fmt.Errorf("vendor %s: %w", v.Name, err)
		}
		pubLine, err := seedOurKey(cfg.keysDir, v, clock.Now())
		if err != nil {
			return fmt.Errorf("vendor %s: our key: %w", v.Name, err)
		}
		u := map[string]any{
			"username":    v.Account,
			"status":      1,
			"description": "ACME Corp (outbound file transfers)",
			"permissions": map[string]any{"/": []string{"*"}},
			"public_keys": []string{pubLine},
			"filters": map[string]any{
				"denied_login_methods": []string{"password", "keyboard-interactive"},
				"allowed_ip":           []string{egressIP + "/32"},
			},
		}
		if _, err := a.do(http.MethodPost, "/users", u, nil); err != nil {
			return fmt.Errorf("vendor %s: create %s: %w", v.Name, v.Account, err)
		}
		hk, err := os.ReadFile(filepath.Join(vdir, "host_keys.pub"))
		if err != nil {
			return fmt.Errorf("vendor %s: host keys: %w", v.Name, err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(hk)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// keyrot reaches the vendor through the egress forwarder; our scheduled jobs dial it directly.
			known = append(known, fmt.Sprintf("[127.0.0.1]:%d %s", v.SFTPPort, line), fmt.Sprintf("[vendor-%s]:2022 %s", v.Name, line))
		}
		fmt.Printf("  vendor %-7s our account %q, 1 key (%s), from %s only\n", v.Name, v.Account, keyLabel(v.StartKey), egressIP)
	}
	if err := os.WriteFile(cfg.knownHosts, []byte(strings.Join(known, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.outLog), 0o755); err != nil {
		return err
	}
	return os.WriteFile(cfg.outLog, nil, 0o644)
}

func keyLabel(k StartKey) string {
	if k.Type == "rsa" {
		return fmt.Sprintf("RSA-%d", k.Bits)
	}
	return k.Type
}

// seedOurKey replaces our key store for one vendor with the starting key, in keyrot's own layout
// (<keys>/<name>/<file> plus the <name>.current pointer), and returns its authorized_keys line.
func seedOurKey(keysDir string, v Vendor, now time.Time) (string, error) {
	dir := filepath.Join(keysDir, v.Name)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	created := now.AddDate(0, 0, -v.StartKey.AgeDays).Format(time.DateOnly)
	comment := fmt.Sprintf("acme-ops created=%s host=%s", created, v.Name)
	var priv any
	file := "id_ed25519_seed"
	switch v.StartKey.Type {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, v.StartKey.Bits)
		if err != nil {
			return "", err
		}
		priv, file = k, "id_rsa_seed"
	default:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		priv = k
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, file)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
	if err := os.WriteFile(path+".pub", []byte(line+"\n"), 0o644); err != nil {
		return "", err
	}
	link := filepath.Join(keysDir, v.Name+".current")
	_ = os.Remove(link)
	if err := os.Symlink(filepath.Join(v.Name, file), link); err != nil {
		return "", err
	}
	return line, nil
}
