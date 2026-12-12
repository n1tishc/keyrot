package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// refereeConfig says where the referee looks. Every source belongs to the world, none to keyrot.
type refereeConfig struct {
	scenario   string // personas: accounts, IPs, servers and their starting keys
	partners   string // the partners' directories: private keys, transfers.jsonl
	deskStore  string // the ticket desk's store
	clock      string
	api        string // the gateway's admin API (the admins' own login, not the EDT API key)
	stateDir   string // holds the admin password
	minRSABits int
	accounts   []string // only these partners (default: all)
	vendorsDir string   // the vendors' side: each vendor's own admin password
	outLog     string   // our MFT's outbound transfer log
	vendors    []string // only these vendors (default: all; none when only --account is given)
	chaosLog   string   // the world's chaos log ("" or missing: no chaos)
}

// gather collects the facts. The gateway is asked as its administrators would ask it.
func gather(cfg refereeConfig) (worldFacts, error) {
	var f worldFacts
	sc, err := LoadScenario(cfg.scenario)
	if err != nil {
		return f, err
	}
	clock, err := simclock.Load(cfg.clock)
	if err != nil {
		return f, err
	}
	f.Now, f.Scale, f.MinRSABits = clock.Now(), clock.Scale, cfg.minRSABits
	if f.Chaos, err = readChaos(cfg.chaosLog); err != nil {
		return f, fmt.Errorf("chaos log: %w", err)
	}
	for _, p := range sc.Partners {
		if (len(cfg.accounts) > 0 && !containsStr(cfg.accounts, p.Account)) || (len(cfg.vendors) > 0 && len(cfg.accounts) == 0) {
			continue
		}
		pf, err := readPartner(p, filepath.Join(cfg.partners, p.Account))
		if err != nil {
			return f, err
		}
		f.Partners = append(f.Partners, pf)
	}
	if f.Tickets, err = readDesk(cfg.deskStore); err != nil {
		return f, err
	}
	if cfg.vendorsDir != "" && (len(cfg.accounts) == 0 || len(cfg.vendors) > 0) {
		vs, err := gatherVendors(sc, cfg.vendorsDir, cfg.outLog)
		if err != nil {
			return f, err
		}
		for _, v := range vs {
			if len(cfg.vendors) == 0 || containsStr(cfg.vendors, v.Vendor.Name) {
				f.Vendors = append(f.Vendors, v)
			}
		}
	}
	pw, err := os.ReadFile(filepath.Join(cfg.stateDir, "gateway-admin.password"))
	if err != nil {
		return f, fmt.Errorf("gateway admin password: %w", err)
	}
	a, err := login(cfg.api, "admin", strings.TrimSpace(string(pw)))
	if err != nil {
		return f, err
	}
	var users []struct {
		Username   string   `json:"username"`
		PublicKeys []string `json:"public_keys"`
	}
	if _, err := a.do(http.MethodGet, "/users?limit=500", nil, &users); err != nil {
		return f, err
	}
	f.GatewayFPs = map[string][]string{}
	for _, u := range users {
		for _, line := range u.PublicKeys {
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
				f.GatewayFPs[u.Username] = append(f.GatewayFPs[u.Username], ssh.FingerprintSHA256(k))
			}
		}
	}
	if _, err := a.do(http.MethodGet, "/defender/hosts", nil, &f.Defender); err != nil {
		return f, err
	}
	return f, nil
}

func containsStr(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// readPartner reads one partner's side: its key files and its own log of transfers.
func readPartner(p Persona, dir string) (partnerFacts, error) {
	pf := partnerFacts{Persona: p, Original: map[string]string{}, Keys: map[string]string{}}
	for _, s := range p.Servers {
		signer, err := loadSigner(filepath.Join(dir, s.Key))
		if err != nil {
			return pf, fmt.Errorf("%s: starting key %s: %w", p.Account, s.Key, err)
		}
		pf.Original[ssh.FingerprintSHA256(signer.PublicKey())] = s.Key
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return pf, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "id_") || strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		if signer, err := loadSigner(filepath.Join(dir, e.Name())); err == nil {
			pf.Keys[ssh.FingerprintSHA256(signer.PublicKey())] = e.Name()
		}
	}
	tf, err := os.Open(filepath.Join(dir, "transfers.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return pf, nil
	}
	if err != nil {
		return pf, err
	}
	defer tf.Close()
	pf.Transfers, err = readTransfers(tf)
	return pf, err
}

// readTransfers parses transfers.jsonl. The bot appends while we read, so a last line without
// its newline is half-written: it is left for the next look.
func readTransfers(r io.Reader) ([]transferRecord, error) {
	var out []transferRecord
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return out, nil // a partial last line (or none)
		}
		if err != nil {
			return out, err
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var tr transferRecord
		if err := json.Unmarshal(line, &tr); err != nil {
			return out, fmt.Errorf("transfers.jsonl: %w", err)
		}
		out = append(out, tr)
	}
}

// readDesk reads the desk's store (written atomically, so never half a file).
func readDesk(path string) ([]desk.Ticket, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st struct {
		Tickets []desk.Ticket `json:"tickets"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("desk %s: %w", path, err)
	}
	return st.Tickets, nil
}
