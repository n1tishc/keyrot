//go:build integration

package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/ftps"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// ---- FTPS (vendor-d): client certificate rotation against a real vsftpd with mutual TLS.

func vendorTrust(t *testing.T, vendor string) []byte {
	t.Helper()
	out, err := exec.Command(filepath.Join(repoRoot, "lab", "vendor-ops.sh"), vendor, "get").Output()
	if err != nil {
		t.Fatalf("read %s trust list: %v", vendor, err)
	}
	return out
}

func currentCert(t *testing.T, name string) tlsx.Cred {
	t.Helper()
	inv := loadInv(t)
	dir, err := os.Readlink(filepath.Join(inv.KeysDir(), name+".current"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := tlsx.LoadCred(filepath.Join(inv.KeysDir(), dir))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ftpsLogin(t *testing.T, cred tlsx.Cred) (*ftps.Client, error) {
	t.Helper()
	inv := loadInv(t)
	e, _ := inv.Endpoint("vendor-d")
	pw, err := os.ReadFile(inv.Path(e.PasswordFile))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := tlsx.LoadPins(inv.TLSPinsPath())
	if err != nil {
		t.Fatal(err)
	}
	return ftps.Dial(context.Background(), ftps.Endpoint{Addr: e.Addr(), Host: e.Host, User: e.Account,
		Password: strings.TrimSpace(string(pw)), Pins: pins}, cred)
}

func TestFTPSAuditFlagsCertificates(t *testing.T) {
	resetLab(t)
	r := keyrot(t, "audit", "--host", "vendor-d", "--json")
	if r.code != 2 {
		t.Fatalf("audit exit = %d, want 2\n%s%s", r.code, r.stdout, r.stderr)
	}
	var out struct {
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"CERT_EXPIRING", "CERT_EXPIRED", "UNKNOWN_KEY"} {
		if out.Summary[code] != 1 {
			t.Errorf("%s = %d, want 1 (summary %v)", code, out.Summary[code], out.Summary)
		}
	}
}

func TestFTPSRotateZeroDowntime(t *testing.T) {
	resetLab(t)
	old := currentCert(t, "vendor-d")
	legacy := tlsx.BundleCerts(vendorTrust(t, "vendor-d"))[1]

	job := exec.Command(bin, "-i", filepath.Join(repoRoot, "inventory.yaml"),
		"transfer", "--host", "vendor-d", "--duration", "6s", "--interval", "50ms")
	var jobOut bytes.Buffer
	job.Stdout, job.Stderr = &jobOut, &jobOut
	if err := job.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)

	r := keyrot(t, "rotate", "--host", "vendor-d", "--grace", "1s")
	if r.code != 0 {
		t.Fatalf("rotate exit = %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if err := job.Wait(); err != nil {
		t.Fatalf("transfer job saw failures during rotation: %v\n%s", err, jobOut.String())
	}
	if !strings.Contains(jobOut.String(), ", 0 failed") || strings.Count(jobOut.String(), "now using key") != 2 {
		t.Fatalf("expected 0 failures and a switch from old to new certificate:\n%s", jobOut.String())
	}

	// Old certificate: refused by the server during the TLS handshake.
	if c, err := ftpsLogin(t, old); err == nil {
		c.Close()
		t.Fatal("old certificate still accepted after rotation")
	} else if !errors.Is(err, sshx.ErrAuthFailed) || !ftps.IsCertRejected(err) {
		t.Fatalf("old certificate failed for the wrong reason: %v", err)
	}

	// New certificate: real round trip; one year validity; unique subject.
	cur := currentCert(t, "vendor-d")
	c, err := ftpsLogin(t, cur)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.VerifyTransfer("itest", 64<<10); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(cur.Cert.NotAfter); left < 364*24*time.Hour {
		t.Errorf("new certificate valid for only %s", left)
	}

	// Vendor trust list: new certificate first, the unrelated legacy entry untouched, old gone.
	certs := tlsx.BundleCerts(vendorTrust(t, "vendor-d"))
	if len(certs) != 2 || tlsx.Fingerprint(certs[0]) != cur.Fingerprint() || tlsx.Fingerprint(certs[1]) != tlsx.Fingerprint(legacy) {
		t.Fatalf("unexpected trust list after rotation (%d certs)", len(certs))
	}

	// Rotating twice in a row exercises two keyrot-issued certificates in the trust list at
	// once (same CN) - the case that broke when subjects were identical (see RUNBOOK).
	if r := keyrot(t, "rotate", "--host", "vendor-d", "--grace", "0"); r.code != 0 {
		t.Fatalf("second rotation failed:\n%s%s", r.stdout, r.stderr)
	}
}

func TestFTPSRollbackDrill(t *testing.T) {
	resetLab(t)
	inv := loadInv(t)
	before := vendorTrust(t, "vendor-d")
	oldTarget, _ := os.Readlink(filepath.Join(inv.KeysDir(), "vendor-d.current"))

	waitJob := startJob(t, "vendor-d", 5*time.Second)
	r := keyrot(t, "rotate", "--host", "vendor-d", "--grace", "0", "--drill-fail-at", "VERIFY_REVOKED", "--json")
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
	if after := vendorTrust(t, "vendor-d"); !bytes.Equal(before, after) {
		t.Errorf("vendor trust list not restored byte for byte")
	}
	if target, _ := os.Readlink(filepath.Join(inv.KeysDir(), "vendor-d.current")); target != oldTarget {
		t.Errorf("client pointer = %s, want %s", target, oldTarget)
	}
	if r := keyrot(t, "transfer", "--host", "vendor-d"); r.code != 0 {
		t.Errorf("old certificate does not transfer after rollback:\n%s", r.stdout)
	}
}

func TestFTPSServerCertChangeFailsClosed(t *testing.T) {
	resetLab(t)
	t.Cleanup(func() { resetLab(t) })
	cmd := exec.Command("make", "-s", "rotate-vendor-d-servercert")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("replace server certificate: %v\n%s", err, out)
	}

	if r := keyrot(t, "scan", "--host", "vendor-d", "--json"); r.code != 1 || !strings.Contains(r.stdout, `"error_kind": "SERVER_CERT_MISMATCH"`) {
		t.Fatalf("scan should fail closed with SERVER_CERT_MISMATCH (exit %d):\n%s", r.code, r.stdout)
	}
	if r := keyrot(t, "rotate", "--host", "vendor-d", "--json"); r.code != 1 || !strings.Contains(r.stdout, `"error_kind": "SERVER_CERT_MISMATCH"`) {
		t.Fatalf("rotate should refuse with SERVER_CERT_MISMATCH (exit %d):\n%s", r.code, r.stdout)
	}
	if r := keyrot(t, "hostkey", "accept", "--host", "vendor-d", "--fingerprint", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); r.code == 0 {
		t.Fatal("accepting a pin the server does not present must be refused")
	}
	pin := exec.Command("make", "-s", "vendor-d-pin")
	pin.Dir = repoRoot
	out, err := pin.Output()
	if err != nil {
		t.Fatal(err)
	}
	if r := keyrot(t, "hostkey", "accept", "--host", "vendor-d", "--fingerprint", strings.TrimSpace(string(out)), "--ticket", "CHG-ITEST"); r.code != 0 {
		t.Fatalf("accept failed:\n%s%s", r.stdout, r.stderr)
	}
	if r := keyrot(t, "scan", "--host", "vendor-d"); r.code != 0 {
		t.Fatalf("scan after accepting the confirmed pin:\n%s", r.stdout)
	}
}
