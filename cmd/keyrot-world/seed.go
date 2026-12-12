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

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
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
	logins     int // how many times the partner logs in with it during seeding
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
	fjordKey := seedKey{file: "id_ed25519", typ: "ed25519", comment: "fjord-prod", registered: daysAgo(30), ref: "CHG-2026-1107", logins: 1}
	return []seedAccount{
		{account: "borealis", description: "Borealis Bank", keys: []seedKey{
			{file: "id_rsa2048", typ: "rsa", bits: 2048, comment: "borealis-prod-2023", registered: date("2023-04-11"), ref: "CHG-2023-0412", logins: 2}}},
		{account: "cobalt", description: "Cobalt Health", keys: []seedKey{
			{file: "id_ed25519", typ: "ed25519", comment: "cobalt-mft01", registered: daysAgo(20), ref: "CHG-2026-1120", logins: 3}}},
		{account: "delta", description: "Delta Logistics", keys: []seedKey{
			{file: "id_rsa4096", typ: "rsa", bits: 4096, comment: "delta-sftp-2026", registered: daysAgo(80), ref: "CHG-2026-0919", logins: 2},
			{file: "id_rsa2048_legacy", typ: "rsa", bits: 2048, comment: "delta-legacy-batch", registered: date("2022-02-07"), ref: "CHG-2022-0207", logins: 1}}},
		{account: "echo", description: "Echo Freight", passwordLogin: true, keys: []seedKey{
			{file: "id_ed25519", typ: "ed25519", comment: "echo@freight-gw", logins: 1}}},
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

func seed(apiURL, stateDir, partnersDir, sftpAddr string) error {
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
	now := time.Now().UTC()
	accts := accounts(now)
	for _, sa := range accts {
		user, err := buildUser(sa, filepath.Join(partnersDir, keyOwner(sa.account)))
		if err != nil {
			return fmt.Errorf("%s: %w", sa.account, err)
		}
		if _, err := a.do(http.MethodPost, "/users", user, nil); err != nil {
			return fmt.Errorf("create %s: %w", sa.account, err)
		}
		fmt.Printf("  account %-11s %d key(s)%s%s\n", sa.account, len(sa.keys),
			map[bool]string{true: ", password login allowed"}[sa.passwordLogin], map[bool]string{true: ", disabled"}[sa.disabled])
	}

	// The partners go about their business: each logs in with the keys it actually uses.
	hk, err := knownhosts.New(filepath.Join(partnersDir, "known_hosts"))
	if err != nil {
		return fmt.Errorf("partner known_hosts: %w", err)
	}
	n := 0
	for _, sa := range accts {
		if sa.disabled {
			continue
		}
		for _, k := range sa.keys {
			for i := 0; i < k.logins; i++ {
				signer, err := loadSigner(filepath.Join(partnersDir, keyOwner(sa.account), k.file))
				if err != nil {
					return err
				}
				if err := upload(sftpAddr, sa.account, signer, hk, fmt.Sprintf("seed-%s-%d.edi", k.comment, i)); err != nil {
					return fmt.Errorf("partner %s login with %s: %w", sa.account, k.comment, err)
				}
				n++
			}
		}
	}
	fmt.Printf("  %d partner login(s) recorded in the gateway log\n", n)
	fmt.Printf("  EDT team API key: %s\n", keyPath)
	return nil
}

type registryRecord struct {
	Added time.Time `json:"added"`
	Ref   string    `json:"ref,omitempty"`
}

func buildUser(sa seedAccount, dir string) (map[string]any, error) {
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
		"filters":     map[string]any{"denied_login_methods": []string{"password", "keyboard-interactive"}},
	}
	if sa.passwordLogin {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		u["password"] = hex.EncodeToString(b) // never used; it only has to exist
		u["filters"] = map[string]any{}
	}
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

// upload logs in as a partner would (strict host key checking against what the partner was
// given at onboarding) and drops one file.
func upload(addr, user string, signer ssh.Signer, hk ssh.HostKeyCallback, name string) error {
	cfg := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hk, Timeout: 10 * time.Second}
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		return err
	}
	defer c.Close()
	f, err := c.Create(name)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "ISA*00*          *00*          *ZZ*%-15s*ZZ*KEYROTGW       *%s~\n", strings.ToUpper(user), time.Now().UTC().Format("060102*1504"))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
