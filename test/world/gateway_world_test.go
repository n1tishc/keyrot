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

	"github.com/n1tishc/keyrot/internal/sftpgo"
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

func TestAddThenRemovePartnerKey(t *testing.T) {
	reseed(t)
	ctx := context.Background()
	c := client(t)
	before, err := c.GetUser(ctx, "cobalt")
	if err != nil {
		t.Fatal(err)
	}
	signer, line := partnerKey(t, "cobalt-mft02")
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	if err := partnerLogin(t, "cobalt", signer); err == nil {
		t.Fatal("the new key logged in before it was added")
	}
	if err := c.AddKey(ctx, "cobalt", line, sftpgo.KeyRecord{Added: time.Now().UTC(), Ref: "TEST"}); err != nil {
		t.Fatal(err)
	}
	if err := partnerLogin(t, "cobalt", signer); err != nil {
		t.Fatalf("partner cannot log in with the added key: %v", err)
	}

	// The gateway's log now attributes a login to the new key - this is the telemetry that
	// tells keyrot a partner has switched.
	var seen bool
	for i := 0; i < 20 && !seen; i++ {
		logins, err := sftpgo.ReadLogins(filepath.Join(worldDir, ".state", "gateway-logs", "sftpgo.log"))
		if err != nil {
			t.Fatal(err)
		}
		_, seen = sftpgo.KeyUsage(logins)["cobalt"][fp]
		if !seen {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !seen {
		t.Fatal("login with the new key is not in the gateway log")
	}

	after, err := c.GetUser(ctx, "cobalt")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != 1 || after.Description != before.Description || len(after.PublicKeys) != len(before.PublicKeys)+1 || after.PasswordLoginAllowed() {
		t.Fatalf("add changed more than the key list: before %+v after %+v", before, after)
	}

	if err := c.RemoveKey(ctx, "cobalt", fp); err != nil {
		t.Fatal(err)
	}
	if err := partnerLogin(t, "cobalt", signer); err == nil {
		t.Fatal("the removed key still logs in")
	}
	final, _ := c.GetUser(ctx, "cobalt")
	if len(final.PublicKeys) != len(before.PublicKeys) || final.Status != 1 {
		t.Fatalf("after remove: %d keys, status %d", len(final.PublicKeys), final.Status)
	}
}

// TestNaivePutWipesAccount documents the real SFTPGo behaviour the client guards against: a PUT
// that carries only the field you meant to change replaces the whole user.
func TestNaivePutWipesAccount(t *testing.T) {
	reseed(t)
	key, _ := sftpgo.LoadAPIKey(filepath.Join(worldDir, ".state", "gateway.apikey"))
	call := func(method, path string, body any) int {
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
	_, line := partnerKey(t, "trap")
	if s := call(http.MethodPost, "/users", map[string]any{"username": "trap_demo", "status": 1,
		"permissions": map[string]any{"/": []string{"*"}}, "public_keys": []string{line}}); s != http.StatusCreated {
		t.Fatalf("create: HTTP %d", s)
	}
	defer call(http.MethodDelete, "/users/trap_demo", nil)

	// "Just update the description."
	if s := call(http.MethodPut, "/users/trap_demo", map[string]any{"description": "updated", "permissions": map[string]any{"/": []string{"*"}}}); s != http.StatusOK {
		t.Fatalf("naive put: HTTP %d", s)
	}
	u, err := client(t).GetUser(context.Background(), "trap_demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.PublicKeys) != 0 || u.Status != 0 {
		t.Fatalf("SFTPGo behaviour changed? keys=%d status=%d (expected the naive PUT to wipe keys and disable the user)", len(u.PublicKeys), u.Status)
	}
	t.Logf("confirmed: a partial PUT removed %d key(s) and disabled the account", 1)
}

// TestKeyrotHasOnlyEDTAccess: keyrot gets the admin API and the log, nothing else. Its inventory
// must not point into the partners' side, and its code must not shell out to docker (the world
// tooling may; keyrot may not).
func TestKeyrotHasOnlyEDTAccess(t *testing.T) {
	b, err := os.ReadFile(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), ".partners") {
		t.Fatal("world/inventory.yaml references the partners' directory")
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
			if strings.Contains(string(src), ".partners") {
				t.Errorf("%s references the partners' directory", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
