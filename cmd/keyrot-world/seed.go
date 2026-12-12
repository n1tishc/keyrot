package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"regexp"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/simclock"
)

// A partner key in the seeded world. registered is when the gateway admins added it (written to
// the account's additional_info the way keyrot records keys it adds); zero means nobody
// recorded it, so keyrot only learns its age from when it first sees it.
type seedKey struct {
	file       string // under world/.partners/<account>/
	typ        string // ed25519 | rsa
	bits       int
	comment    string
	registered time.Time
	ref        string
}

type seedAccount struct {
	account       string
	description   string
	keys          []seedKey
	passwordLogin bool // account also accepts a password (a policy violation)
	disabled      bool
}

// accounts is the seeded starting state. Every imperfection is one a real gateway accumulates:
//
//	borealis    RSA-2048 key registered in 2023                 -> WEAK_KEY_SIZE + KEY_TOO_OLD
//	cobalt      ed25519, 20 days old                            -> healthy
//	delta       RSA-4096, 80 days old                           -> ROTATION_DUE
//	            + RSA-2048 from 2022 that was never removed after the last rotation, and is
//	              STILL used by one of Delta's servers           -> weak + too old, and in use
//	echo        ed25519 added by hand, no record of when; the account also accepts a password
//	                                                            -> PASSWORD_LOGIN
//	fjord       ed25519, 30 days old                            -> healthy, but...
//	fjord_test  ...the same key opens a test account nobody owns -> UNMANAGED_ACCOUNT + DUPLICATE_KEY
//	hollis      a partner that left in 2024; disabled, never deleted -> UNMANAGED_ACCOUNT + KEY_TOO_OLD
//	granite     in the inventory (onboarding started), no account yet -> MISSING_ACCOUNT
func accounts(now time.Time) []seedAccount {
	daysAgo := func(d int) time.Time { return now.AddDate(0, 0, -d).Truncate(24 * time.Hour) }
	date := func(s string) time.Time { t, _ := time.Parse(time.DateOnly, s); return t }
	fjordKey := seedKey{file: "id_ed25519", typ: "ed25519", comment: "fjord-prod", registered: daysAgo(30), ref: "CHG-2026-1107"}
	return []seedAccount{
		{account: "borealis", description: "Borealis Bank", keys: []seedKey{
			{file: "id_rsa2048", typ: "rsa", bits: 2048, comment: "borealis-prod-2023", registered: date("2023-04-11"), ref: "CHG-2023-0412"}}},
		{account: "cobalt", description: "Cobalt Health", keys: []seedKey{
			{file: "id_ed25519", typ: "ed25519", comment: "cobalt-mft01", registered: daysAgo(20), ref: "CHG-2026-1120"}}},
		{account: "delta", description: "Delta Logistics", keys: []seedKey{
			{file: "id_rsa4096", typ: "rsa", bits: 4096, comment: "delta-sftp-2026", registered: daysAgo(80), ref: "CHG-2026-0919"},
			{file: "id_rsa2048_legacy", typ: "rsa", bits: 2048, comment: "delta-legacy-batch", registered: date("2022-02-07"), ref: "CHG-2022-0207"}}},
		{account: "echo", description: "Echo Freight", passwordLogin: true, keys: []seedKey{
			{file: "id_ed25519", typ: "ed25519", comment: "echo@freight-gw"}}},
		{account: "fjord", description: "Fjord Insurance", keys: []seedKey{fjordKey}},
		{account: "fjord_test", description: "test account, 2025 onboarding", keys: []seedKey{fjordKey}},
		{account: "hollis", description: "Hollis Packaging (offboarded 2024)", disabled: true, keys: []seedKey{
			{file: "id_ed25519", typ: "ed25519", comment: "hollis-2021", registered: date("2021-08-30"), ref: "CHG-2021-0830"}}},
	}
}

// keyOwner maps an account to the partner directory holding its private keys (fjord_test uses
// Fjord's key: same partner, same key - which is exactly the problem).
func keyOwner(account string) string {
	if account == "fjord_test" {
		return "fjord"
	}
	return account
}

func seed(apiURL, stateDir, partnersDir, scenarioPath, clockFile string) error {
	sc, err := LoadScenario(scenarioPath)
	if err != nil {
		return err
	}
	clock, err := simclock.Load(clockFile)
	if err != nil {
		return err
	}
	pw, err := os.ReadFile(filepath.Join(stateDir, "gateway-admin.password"))
	if err != nil {
		return err
	}
	a, err := login(apiURL, "admin", strings.TrimSpace(string(pw)))
	if err != nil {
		return err
	}
	keyPath, err := ensureAPIKey(a, stateDir)
	if err != nil {
		return fmt.Errorf("API key: %w", err)
	}
	if err := a.deleteAllUsers(); err != nil {
		return err
	}
	if err := a.clearDefender(); err != nil {
		return fmt.Errorf("clear defender: %w", err)
	}
	// Key registrations are back-dated against the SIM clock: that is the "now" keyrot audits with.
	accts := accounts(clock.Now())
	for _, sa := range accts {
		dir := filepath.Join(partnersDir, keyOwner(sa.account))
		if err := resetPartnerDir(dir); err != nil {
			return err
		}
		// Each partner may connect only from its own fixed IP, as on a real gateway.
		var allowed []string
		if p, ok := sc.Persona(keyOwner(sa.account)); ok && p.IP != "" {
			allowed = []string{p.IP + "/32"}
		}
		user, err := buildUser(sa, dir, allowed)
		if err != nil {
			return fmt.Errorf("%s: %w", sa.account, err)
		}
		if _, err := a.do(http.MethodPost, "/users", user, nil); err != nil {
			return fmt.Errorf("create %s: %w", sa.account, err)
		}
		ip := "any IP"
		if len(allowed) > 0 {
			ip = "from " + allowed[0]
		}
		fmt.Printf("  account %-11s %d key(s), %s%s%s\n", sa.account, len(sa.keys), ip,
			map[bool]string{true: ", password login allowed"}[sa.passwordLogin], map[bool]string{true: ", disabled"}[sa.disabled])
	}
	fmt.Printf("  EDT team API key: %s\n", keyPath)
	return nil
}

// botKey matches key files a partner bot generated during a run (seeded keys have no timestamp).
var botKey = regexp.MustCompile(`_\d{8}T\d{4}$`)

// resetPartnerDir forgets everything a partner bot did in a previous run: its state, its
// transfer log and the keys it generated. The seeded keys stay.
func resetPartnerDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if n == "state.json" || n == "transfers.jsonl" || n == acceptedHostKeys || n == hostKeyNotice || botKey.MatchString(n) {
			if err := os.Remove(filepath.Join(dir, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

type registryRecord struct {
	Added time.Time `json:"added"`
	Ref   string    `json:"ref,omitempty"`
}

func buildUser(sa seedAccount, dir string, allowedIP []string) (map[string]any, error) {
	var pubs []string
	reg := map[string]registryRecord{}
	for _, k := range sa.keys {
		pub, err := ensureKey(dir, k)
		if err != nil {
			return nil, err
		}
		pubs = append(pubs, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))+" "+k.comment)
		if !k.registered.IsZero() {
			reg[ssh.FingerprintSHA256(pub)] = registryRecord{Added: k.registered, Ref: k.ref}
		}
	}
	u := map[string]any{
		"username":    sa.account,
		"status":      map[bool]int{false: 1, true: 0}[sa.disabled],
		"description": sa.description,
		"permissions": map[string]any{"/": []string{"*"}},
		"public_keys": pubs,
	}
	filters := map[string]any{"denied_login_methods": []string{"password", "keyboard-interactive"}}
	if sa.passwordLogin {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		u["password"] = hex.EncodeToString(b) // never used; it only has to exist
		filters = map[string]any{}
	}
	if len(allowedIP) > 0 {
		filters["allowed_ip"] = allowedIP
	}
	u["filters"] = filters
	if len(reg) > 0 {
		b, _ := json.Marshal(map[string]any{"keyrot": map[string]any{"keys": reg}})
		u["additional_info"] = string(b)
	}
	return u, nil
}

// ensureKey generates the partner's key pair once (OpenSSH format, 0600) and reuses it.
func ensureKey(dir string, k seedKey) (ssh.PublicKey, error) {
	path := filepath.Join(dir, k.file)
	if s, err := loadSigner(path); err == nil {
		return s.PublicKey(), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var priv any
	switch k.typ {
	case "ed25519":
		_, p, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		priv = p
	case "rsa":
		p, err := rsa.GenerateKey(rand.Reader, k.bits)
		if err != nil {
			return nil, err
		}
		priv = p
	default:
		return nil, fmt.Errorf("unknown key type %q", k.typ)
	}
	block, err := ssh.MarshalPrivateKey(priv, k.comment)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + k.comment + "\n"
	if err := os.WriteFile(path+".pub", []byte(pubLine), 0o644); err != nil {
		return nil, err
	}
	return s.PublicKey(), nil
}

func loadSigner(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}
