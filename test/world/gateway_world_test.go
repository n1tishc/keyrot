//go:build world

// World tests: run against the real SFTPGo gateway (make world-up) through the real CLI binary
// and the real admin API.
//
//	make test-world
//
// They play a partner (their own key pair) to prove that what keyrot does to an account is what
// a partner experiences at login. Every test re-seeds the gateway first.
package world

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
)

var (
	repoRoot = func() string {
		_, f, _, _ := runtime.Caller(0)
		return filepath.Dir(filepath.Dir(filepath.Dir(f)))
	}()
	bin       = filepath.Join(repoRoot, "bin", "keyrot")
	worldDir  = filepath.Join(repoRoot, "world")
	inventory = filepath.Join(worldDir, "inventory.yaml")
	apiURL    = "http://127.0.0.1:8400"
	sftpAddr  = "127.0.0.1:2400"
)

func reseed(t *testing.T) {
	t.Helper()
	out, err := exec.Command(filepath.Join(worldDir, "world.sh"), "seed").CombinedOutput()
	if err != nil {
		t.Fatalf("world.sh seed: %v\n%s", err, out)
	}
}

func client(t *testing.T) *sftpgo.Client {
	t.Helper()
	key, err := sftpgo.LoadAPIKey(filepath.Join(worldDir, ".state", "gateway.apikey"))
	if err != nil {
		t.Fatal(err)
	}
	return sftpgo.New(apiURL, key)
}

func keyrot(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"-i", inventory}, args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

// partnerKey generates a key pair the way a partner would (keyrot never sees the private half).
func partnerKey(t *testing.T, comment string) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
}

// partnerLogin logs in and uploads a file, verifying the gateway's host key like a partner.
func partnerLogin(t *testing.T, user string, s ssh.Signer) error {
	t.Helper()
	hk, err := knownhosts.New(filepath.Join(worldDir, ".partners", "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ssh.Dial("tcp", sftpAddr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(s)}, HostKeyCallback: hk, Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		return err
	}
	defer c.Close()
	f, err := c.Create(fmt.Sprintf("worldtest-%d.edi", time.Now().UnixNano()))
	if err != nil {
		return err
	}
	_, _ = f.Write([]byte("ISA*00~\n"))
	return f.Close()
}

func TestGatewayAuditFindsSeededProblems(t *testing.T) {
	reseed(t)
	out, code := keyrot(t, "gateway", "audit", "--json")
	if code != 2 {
		t.Fatalf("exit %d, want 2 (violations)\n%s", code, out)
	}
	var res struct {
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := map[string]int{"UNMANAGED_ACCOUNT": 2, "MISSING_ACCOUNT": 1, "PASSWORD_LOGIN": 1, "WEAK_KEY_SIZE": 2,
		"KEY_TOO_OLD": 3, "DUPLICATE_KEY": 2, "ROTATION_DUE": 1}
	for code, n := range want {
		if res.Summary[code] != n {
			t.Errorf("%s = %d, want %d (summary %v)", code, res.Summary[code], n, res.Summary)
		}
	}
}

// adminCall is a raw admin API call with the EDT team's key (for test fixtures only).
func adminCall(t *testing.T, method, path string, body any) int {
	t.Helper()
	key, _ := sftpgo.LoadAPIKey(filepath.Join(worldDir, ".state", "gateway.apikey"))
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, apiURL+"/api/v2"+path, bytes.NewReader(b))
	req.Header.Set("X-SFTPGO-API-KEY", key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestAddThenRemovePartnerKey uses a throwaway account the test can log in to from the host
// (the real partner accounts accept logins only from their partner's IP).
func TestAddThenRemovePartnerKey(t *testing.T) {
	reseed(t)
	ctx := context.Background()
	c := client(t)
	first, firstLine := partnerKey(t, "worldtest-1")
	if s := adminCall(t, http.MethodPost, "/users", map[string]any{"username": "worldtest", "status": 1, "description": "world test",
		"permissions": map[string]any{"/": []string{"*"}}, "public_keys": []string{firstLine},
		"filters": map[string]any{"denied_login_methods": []string{"password", "keyboard-interactive"}}}); s != http.StatusCreated {
		t.Fatalf("create worldtest: HTTP %d", s)
	}
	defer adminCall(t, http.MethodDelete, "/users/worldtest", nil)
	if err := partnerLogin(t, "worldtest", first); err != nil {
		t.Fatalf("baseline login: %v", err)
	}
	before, err := c.GetUser(ctx, "worldtest")
	if err != nil {
		t.Fatal(err)
	}
	signer, line := partnerKey(t, "worldtest-2")
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	if err := partnerLogin(t, "worldtest", signer); err == nil {
		t.Fatal("the new key logged in before it was added")
	}
	if err := c.AddKey(ctx, "worldtest", line, sftpgo.KeyRecord{Added: simNow(t), Ref: "TEST"}); err != nil {
		t.Fatal(err)
	}
	if err := partnerLogin(t, "worldtest", signer); err != nil {
		t.Fatalf("cannot log in with the added key: %v", err)
	}
	waitFor(t, 10*time.Second, "login with the new key in the gateway log", func() bool {
		_, ok := loginsBy(t, "worldtest")[fp]
		return ok
	})
	after, err := c.GetUser(ctx, "worldtest")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != 1 || after.Description != before.Description || len(after.PublicKeys) != 2 || after.PasswordLoginAllowed() {
		t.Fatalf("add changed more than the key list: before %+v after %+v", before, after)
	}
	if err := c.RemoveKey(ctx, "worldtest", fp); err != nil {
		t.Fatal(err)
	}
	if err := partnerLogin(t, "worldtest", signer); err == nil {
		t.Fatal("the removed key still logs in")
	}
	if err := partnerLogin(t, "worldtest", first); err != nil {
		t.Fatalf("the remaining key stopped working: %v", err)
	}
}

// simNow is the world's sim time: every date written to the gateway is on the sim clock.
func simNow(t *testing.T) time.Time {
	t.Helper()
	c, err := simclock.Load(filepath.Join(worldDir, ".sim", "clock.json"))
	if err != nil {
		t.Fatal(err)
	}
	return c.Now()
}

func waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", limit, what)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// loginsBy returns, for one account, fingerprint -> source IPs seen in the gateway log.
func loginsBy(t *testing.T, account string) map[string][]string {
	t.Helper()
	logins, err := sftpgo.ReadLogins(filepath.Join(worldDir, ".state", "gateway-logs", "sftpgo.log"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, l := range logins {
		if l.Username == account && l.Fingerprint != "" {
			out[l.Fingerprint] = append(out[l.Fingerprint], l.IP)
		}
	}
	return out
}

// TestPartnersAreOnline: every partner container sends files with its seeded key(s), from its
// own IP.
func TestPartnersAreOnline(t *testing.T) {
	reseed(t)
	want := map[string]string{"borealis": "172.30.0.21", "cobalt": "172.30.0.22", "delta": "172.30.0.23", "echo": "172.30.0.24", "fjord": "172.30.0.25"}
	for account, ip := range want {
		waitFor(t, 30*time.Second, account+" logging in", func() bool { return len(loginsBy(t, account)) > 0 })
		for fp, ips := range loginsBy(t, account) {
			for _, got := range ips {
				if got != ip {
					t.Errorf("%s logged in with %s from %s, want only %s", account, fp, got, ip)
				}
			}
		}
	}
	// Delta's forgotten batch server uses the 2022 key: both of Delta's keys are in use.
	if n := len(loginsBy(t, "delta")); n != 2 {
		t.Errorf("delta logs in with %d key(s), want 2 (shipments + legacy-batch)", n)
	}
}

// TestCobaltKeyChangeByTicket plays the EDT side of one inbound rotation by hand against the live
// Cobalt bot (fast, 24x7 persona): request by ticket, receive the public key days (sim) later,
// add it next to the old one, tell them, watch the logs show the switch, remove the old key.
func TestCobaltKeyChangeByTicket(t *testing.T) {
	reseed(t)
	ctx := context.Background()
	edt := desk.NewClient("http://127.0.0.1:8500", desk.UserEDT)
	gw := client(t)
	before, err := gw.GetUser(ctx, "cobalt")
	if err != nil {
		t.Fatal(err)
	}
	oldFP := before.Keys()[0].Fingerprint
	waitFor(t, 30*time.Second, "cobalt's first transfer", func() bool { _, ok := loginsBy(t, "cobalt")[oldFP]; return ok })

	tk, err := edt.Create(ctx, desk.NewTicket{Account: "cobalt", Kind: desk.KindKeyRotation, Subject: "SFTP key rotation",
		Action: desk.ActionRequestKey, Body: "Please send a new ed25519 public key for your account on our gateway."})
	if err != nil {
		t.Fatal(err)
	}
	var keyLine string
	waitFor(t, 60*time.Second, "cobalt's new public key on the ticket", func() bool {
		tk, err = edt.Get(ctx, tk.ID)
		if err == nil && tk.Last().Action == desk.ActionPublicKey {
			keyLine = tk.Last().PublicKey
			return true
		}
		return false
	})
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("cobalt sent %q (%v)", keyLine, err)
	}
	newFP := ssh.FingerprintSHA256(pub)
	if err := gw.AddKey(ctx, "cobalt", keyLine, sftpgo.KeyRecord{Added: simNow(t), Ref: tk.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := edt.Comment(ctx, tk.ID, desk.NewComment{Action: desk.ActionKeyInstalled, Body: "Your new key is active next to the old one. Please switch."}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 60*time.Second, "cobalt logging in with the new key", func() bool { _, ok := loginsBy(t, "cobalt")[newFP]; return ok })
	tk, _ = edt.Get(ctx, tk.ID)
	if tk.Last().Action != desk.ActionSwitched {
		t.Errorf("cobalt switched but did not say so: %+v", tk.Last())
	}
	if err := gw.RemoveKey(ctx, "cobalt", oldFP); err != nil {
		t.Fatal(err)
	}
	// Two more transfers (2 sim hours apart = 5 real seconds) with the new key only, and no
	// failure on the partner's side.
	start := len(transfers(t, "cobalt"))
	waitFor(t, 30*time.Second, "two more cobalt transfers", func() bool { return len(transfers(t, "cobalt")) >= start+2 })
	for _, r := range transfers(t, "cobalt")[start:] {
		if !r.OK || r.KeyFP != newFP {
			t.Errorf("transfer after the old key was removed: %+v", r)
		}
	}
}

type transfer struct {
	OK    bool   `json:"ok"`
	KeyFP string `json:"key_fingerprint"`
	Error string `json:"error"`
}

// transfers reads the partner's own transfer log (test-only peek at the partner's side).
func transfers(t *testing.T, account string) []transfer {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(worldDir, ".partners", account, "transfers.jsonl"))
	if err != nil {
		return nil
	}
	var out []transfer
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r transfer
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// TestNaivePutWipesAccount documents the real SFTPGo behaviour the client guards against: a PUT
// that carries only the field you meant to change replaces the whole user.
func TestNaivePutWipesAccount(t *testing.T) {
	reseed(t)
	_, line := partnerKey(t, "trap")
	if s := adminCall(t, http.MethodPost, "/users", map[string]any{"username": "trap_demo", "status": 1,
		"permissions": map[string]any{"/": []string{"*"}}, "public_keys": []string{line}}); s != http.StatusCreated {
		t.Fatalf("create: HTTP %d", s)
	}
	defer adminCall(t, http.MethodDelete, "/users/trap_demo", nil)

	// "Just update the description."
	if s := adminCall(t, http.MethodPut, "/users/trap_demo", map[string]any{"description": "updated", "permissions": map[string]any{"/": []string{"*"}}}); s != http.StatusOK {
		t.Fatalf("naive put: HTTP %d", s)
	}
	u, err := client(t).GetUser(context.Background(), "trap_demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.PublicKeys) != 0 || u.Status != 0 {
		t.Fatalf("SFTPGo behaviour changed? keys=%d status=%d (expected the naive PUT to wipe keys and disable the user)", len(u.PublicKeys), u.Status)
	}
	t.Log("confirmed: a partial PUT removed the key and disabled the account")
}

// TestKeyrotHasOnlyEDTAccess: keyrot gets the admin API and the log, nothing else (outbound: its
// own keys, its own MFT's transfer log, and the desk; never a vendor's admin access). Its inventory
// must not point into the partners' side, and its code must not shell out to docker (the world
// tooling may; keyrot may not).
func TestKeyrotHasOnlyEDTAccess(t *testing.T) {
	b, err := os.ReadFile(inventory)
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{".partners", ".vendors", "chaos.jsonl"} {
		if strings.Contains(string(b), side) {
			t.Fatalf("world/inventory.yaml references the other side's directory %s", side)
		}
	}
	for _, dir := range []string{"cmd/keyrot", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(src), `"docker"`) || strings.Contains(string(src), "docker exec") {
				t.Errorf("%s shells out to docker", path)
			}
			// chaos.jsonl: the world's record of what it broke on purpose. The referee reads it;
			// keyrot must cope with what it sees, as an EDT team would.
			for _, side := range []string{".partners", ".vendors", "chaos.jsonl"} {
				if strings.Contains(string(src), side) {
					t.Errorf("%s references the other side's directory %s", path, side)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
