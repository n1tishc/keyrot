//go:build integration

// Integration tests: run against the docker compose lab (make lab-up) using the real CLI binary.
//
//	make test-integration
//
// The tests mutate the lab, so they run sequentially and reset it with lab/bootstrap.sh first.
package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

var (
	repoRoot = func() string {
		_, f, _, _ := runtime.Caller(0)
		return filepath.Dir(filepath.Dir(f))
	}()
	bin = filepath.Join(repoRoot, "bin", "keyrot")
)

type cmdResult struct {
	stdout, stderr string
	code           int
}

func keyrot(t *testing.T, args ...string) cmdResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append([]string{"-i", filepath.Join(repoRoot, "inventory.yaml")}, args...)...)
	cmd.Dir = repoRoot
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run keyrot %v: %v", args, err)
	}
	return cmdResult{out.String(), errb.String(), code}
}

func resetLab(t *testing.T) {
	t.Helper()
	cmd := exec.Command(filepath.Join(repoRoot, "lab", "bootstrap.sh"))
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
}

func loadInv(t *testing.T) *inventory.Inventory {
	t.Helper()
	inv, err := inventory.Load(filepath.Join(repoRoot, "inventory.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func dial(t *testing.T, inv *inventory.Inventory, name string, signer ssh.Signer) (*sshx.Client, error) {
	t.Helper()
	e, err := inv.Endpoint(name)
	if err != nil {
		t.Fatal(err)
	}
	return sshx.Dial(context.Background(), sshx.DialConfig{Addr: e.Addr(), User: e.Account, Signer: signer,
		KnownHosts: inv.KnownHostsPath()})
}

func signerAt(t *testing.T, path string) ssh.Signer {
	t.Helper()
	s, _, err := sshx.LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authorizedKeys(t *testing.T, inv *inventory.Inventory, name string) []byte {
	t.Helper()
	e, _ := inv.Endpoint(name)
	c, err := dial(t, inv, name, signerAt(t, inv.CurrentKeyPath(e)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	data, _, err := c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// startJob runs `keyrot transfer` against host in a loop (what a production job does: re-read
// <endpoint>.current on every attempt) and returns a function that waits for it and fails the
// test if any transfer failed.
func startJob(t *testing.T, host string, d time.Duration) func() string {
	t.Helper()
	job := exec.Command(bin, "-i", filepath.Join(repoRoot, "inventory.yaml"),
		"transfer", "--host", host, "--duration", d.String(), "--interval", "50ms")
	var out bytes.Buffer
	job.Stdout, job.Stderr = &out, &out
	if err := job.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	return func() string {
		t.Helper()
		if err := job.Wait(); err != nil || !strings.Contains(out.String(), ", 0 failed") {
			t.Fatalf("transfer job saw failures: %v\n%s", err, out.String())
		}
		return out.String()
	}
}

func TestMain(m *testing.M) {
	if _, err := os.Stat(bin); err != nil {
		panic("build the CLI first: make build (" + err.Error() + ")")
	}
	os.Exit(m.Run())
}

func TestAuditFlagsSeededViolations(t *testing.T) {
	resetLab(t)
	r := keyrot(t, "audit", "--json")
	if r.code != 2 {
		t.Fatalf("audit exit = %d, want 2\n%s%s", r.code, r.stdout, r.stderr)
	}
	var out struct {
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	for code, min := range map[string]int{"WEAK_KEY_SIZE": 1, "KEY_TOO_OLD": 1, "UNKNOWN_KEY": 2, "DUPLICATE_KEY": 2, "ROTATION_DUE": 1} {
		if out.Summary[code] < min {
			t.Errorf("%s = %d, want >= %d (summary %v)", code, out.Summary[code], min, out.Summary)
		}
	}
}

// The core claim: rotation with zero failed transfers, old key rejected, new key works.
func TestRotateZeroDowntime(t *testing.T) {
	resetLab(t)
	inv := loadInv(t)
	e, _ := inv.Endpoint("vendor-a")
	oldSigner := signerAt(t, inv.CurrentKeyPath(e))

	// A transfer job hammering the endpoint for the whole rotation.
	job := exec.Command(bin, "-i", filepath.Join(repoRoot, "inventory.yaml"),
		"transfer", "--host", "vendor-a", "--duration", "8s", "--interval", "50ms")
	var jobOut bytes.Buffer
	job.Stdout, job.Stderr = &jobOut, &jobOut
	if err := job.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1 * time.Second)

	r := keyrot(t, "rotate", "--host", "vendor-a", "--account", "svc_edt", "--grace", "1s")
	if r.code != 0 {
		t.Fatalf("rotate exit = %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if err := job.Wait(); err != nil {
		t.Fatalf("transfer job saw failures during rotation: %v\n%s", err, jobOut.String())
	}
	if !strings.Contains(jobOut.String(), ", 0 failed") || strings.Count(jobOut.String(), "now using key") != 2 {
		t.Fatalf("expected 0 failures and a switch from old to new key:\n%s", jobOut.String())
	}

	// Old key: rejected at authentication.
	if c, err := dial(t, inv, "vendor-a", oldSigner); err == nil {
		c.Close()
		t.Fatal("old key still accepted after rotation")
	} else if sshx.ErrorKind(err) != sshx.KindAuthFailed {
		t.Fatalf("old key failed for the wrong reason: %v", err)
	}

	// New key: transfers a file with matching checksum.
	newSigner := signerAt(t, inv.CurrentKeyPath(e))
	if newSigner.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("new key type = %s", newSigner.PublicKey().Type())
	}
	c, err := dial(t, inv, "vendor-a", newSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.VerifyTransfer("itest", 128<<10); err != nil {
		t.Fatal(err)
	}

	// authorized_keys still 0600 and contains exactly the new key.
	data, mode, err := c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode != 0o600 {
		t.Errorf("authorized_keys mode = %#o", mode)
	}
	keys := sshx.ParseAuthorizedKeys(data)
	if len(keys) != 1 || keys[0].Fingerprint != ssh.FingerprintSHA256(newSigner.PublicKey()) ||
		!strings.Contains(keys[0].Comment, "keyrot created=") {
		t.Errorf("unexpected authorized_keys after rotation:\n%s", data)
	}
}

// A real failure after the old key has been revoked must restore everything.
func TestRotateRollbackDrill(t *testing.T) {
	resetLab(t)
	inv := loadInv(t)
	e, _ := inv.Endpoint("vendor-b")
	before := authorizedKeys(t, inv, "vendor-b")
	oldTarget, _ := os.Readlink(inv.CurrentKeyPath(e))

	// A job keeps transferring through the whole drill: rollback must not open an auth gap
	// either (clients are moved back before the new key is removed). The grace period is what
	// covers a job attempt that loaded the old key just before CUTOVER; with --grace 0 such an
	// attempt can authenticate after REVOKE, which flaked in CI.
	waitJob := startJob(t, "vendor-b", 6*time.Second)
	r := keyrot(t, "rotate", "--host", "vendor-b", "--force", "--grace", "1s", "--drill-fail-at", "VERIFY_REVOKED", "--json")
	waitJob()
	if r.code != 1 {
		t.Fatalf("drill exit = %d, want 1\n%s%s", r.code, r.stdout, r.stderr)
	}
	var res struct {
		Status     string `json:"status"`
		FailedStep string `json:"failed_step"`
		RolledBack bool   `json:"rolled_back"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	if res.Status != "failed" || res.FailedStep != "VERIFY_REVOKED" || !res.RolledBack {
		t.Fatalf("result = %+v", res)
	}
	if after := authorizedKeys(t, inv, "vendor-b"); !bytes.Equal(before, after) {
		t.Errorf("authorized_keys not restored byte-for-byte:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if target, _ := os.Readlink(inv.CurrentKeyPath(e)); target != oldTarget {
		t.Errorf("client pointer = %s, want %s", target, oldTarget)
	}
	if r := keyrot(t, "transfer", "--host", "vendor-b"); r.code != 0 {
		t.Errorf("old key does not transfer after rollback:\n%s", r.stdout)
	}
}

func TestEveryRotationStepIsAuditLogged(t *testing.T) {
	inv := loadInv(t)
	data, err := os.ReadFile(filepath.Join(inv.StateDir(), "audit.log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"ROTATE_START", "ROTATE_STAGE", "ROTATE_VERIFY_NEW", "ROTATE_CUTOVER",
		"ROTATE_REVOKE", "ROTATE_VERIFY_REVOKED", "ROTATE_COMPLETE", "ROTATE_ROLLBACK", "ROTATE_FAILED"} {
		if !bytes.Contains(data, []byte(`"action":"`+action+`"`)) {
			t.Errorf("audit log has no %s event", action)
		}
	}
}

// One broken vendor must not block the others, and must fail cleanly with a diagnosable kind.
func TestBatchRotationIsolatesFailures(t *testing.T) {
	resetLab(t)
	if out, err := exec.Command("docker", "exec", "-u", "svc_edt", "keyrot-vendor-c", "chmod", "777", "/config/.ssh").CombinedOutput(); err != nil {
		t.Fatalf("break vendor-c: %v %s", err, out)
	}
	t.Cleanup(func() { resetLab(t) })

	r := keyrot(t, "rotate", "--all", "--force", "--concurrency", "3", "--grace", "0", "--json")
	if r.code != 1 {
		t.Fatalf("exit = %d, want 1\n%s%s", r.code, r.stdout, r.stderr)
	}
	var results []struct {
		Endpoint   string `json:"endpoint"`
		Status     string `json:"status"`
		FailedStep string `json:"failed_step"`
		ErrorKind  string `json:"error_kind"`
		RolledBack bool   `json:"rolled_back"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &results); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	got := map[string]string{}
	for _, res := range results {
		got[res.Endpoint] = res.Status
		if res.Endpoint == "vendor-c" && (res.FailedStep != "PREFLIGHT" || res.ErrorKind != sshx.KindAuthFailed) {
			t.Errorf("vendor-c: %+v, want PREFLIGHT/AUTH_FAILED", res)
		}
	}
	if got["vendor-a"] != "success" || got["vendor-b"] != "success" || got["vendor-c"] != "failed" {
		t.Fatalf("statuses = %v", got)
	}
}

// A vendor host key change must fail closed, and only an explicit, matching acceptance restores trust.
func TestHostKeyChangeFailsClosed(t *testing.T) {
	resetLab(t)
	t.Cleanup(func() { resetLab(t) })
	cmd := exec.Command("make", "rotate-vendor-b-hostkey")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rotate host key: %v\n%s", err, out)
	}

	if r := keyrot(t, "scan", "--host", "vendor-b", "--json"); r.code != 1 || !strings.Contains(r.stdout, `"error_kind": "HOST_KEY_MISMATCH"`) {
		t.Fatalf("scan should fail closed with HOST_KEY_MISMATCH (exit %d):\n%s", r.code, r.stdout)
	}
	if r := keyrot(t, "rotate", "--host", "vendor-b", "--force", "--json"); r.code != 1 || !strings.Contains(r.stdout, `"error_kind": "HOST_KEY_MISMATCH"`) {
		t.Fatalf("rotate should refuse with HOST_KEY_MISMATCH (exit %d):\n%s", r.code, r.stdout)
	}

	// Out-of-band fingerprint (what the vendor would send).
	out, err := exec.Command("docker", "exec", "keyrot-vendor-b", "ssh-keygen", "-lf", "/config/ssh_host_keys/ssh_host_ed25519_key.pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	fp := strings.Fields(string(out))[1]

	if r := keyrot(t, "hostkey", "accept", "--host", "vendor-b", "--fingerprint", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); r.code == 0 {
		t.Fatal("accepting a fingerprint the server does not present must fail")
	}
	if r := keyrot(t, "hostkey", "accept", "--host", "vendor-b", "--fingerprint", fp, "--ticket", "CHG-TEST"); r.code != 0 {
		t.Fatalf("accept: %s%s", r.stdout, r.stderr)
	}
	if r := keyrot(t, "scan", "--host", "vendor-b"); r.code != 0 || !strings.Contains(r.stdout, fp) {
		t.Fatalf("scan after accept: exit %d\n%s", r.code, r.stdout)
	}
	inv := loadInv(t)
	data, _ := os.ReadFile(filepath.Join(inv.StateDir(), "audit.log.jsonl"))
	for _, a := range []string{"HOST_KEY_MISMATCH", "HOST_KEY_ACCEPT_REFUSED", "HOST_KEY_ACCEPTED"} {
		if !bytes.Contains(data, []byte(`"action":"`+a+`"`)) {
			t.Errorf("no %s event in audit log", a)
		}
	}
}
