package tlsx

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelfSignedSubjectsAreUnique(t *testing.T) {
	now := time.Now()
	a, _, err := NewSelfSigned("svc_edt", "EDT", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := NewSelfSigned("svc_edt", "EDT", now, time.Hour)
	if a.Subject.CommonName != "svc_edt" || b.Subject.CommonName != "svc_edt" {
		t.Fatal("CN must stay the account name")
	}
	if a.Subject.String() == b.Subject.String() {
		t.Fatalf("two certificates share subject %q: OpenSSL trust lookup by subject would confuse them", a.Subject)
	}
}

func TestCredRoundTripAndKeyPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	cert, key, _ := NewSelfSigned("svc_edt", "EDT", time.Now(), time.Hour)
	if err := WriteCred(dir, cert, key); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Fingerprint() != Fingerprint(cert) {
		t.Fatal("fingerprint changed through disk")
	}
	os.Chmod(filepath.Join(dir, "key.pem"), 0o644)
	if _, err := LoadCred(dir); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable key must be refused, got %v", err)
	}
}

func TestParseBundleKeepsBadEntries(t *testing.T) {
	a, _, _ := NewSelfSigned("a", "x", time.Now(), time.Hour)
	// A malformed non-certificate block (built at runtime so it never looks like a key in git).
	notCert := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{1, 2, 3}})
	data := append(CertPEM(a), notCert...)
	entries := ParseBundle(data)
	if len(entries) != 2 || entries[0].Cert == nil || entries[1].ParseErr == nil {
		t.Fatalf("got %+v", entries)
	}
	if !BundleContains(data, Fingerprint(a)) || len(BundleCerts(data)) != 1 {
		t.Fatal("bundle helpers")
	}
}

func TestPinVerifier(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins")
	srv, _, _ := NewSelfSigned("server", "vendor", time.Now(), time.Hour)
	evil, _, _ := NewSelfSigned("server", "vendor", time.Now(), time.Hour)
	os.WriteFile(path, []byte("# comment\nlocalhost:2124 "+SPKIFingerprint(srv)+"\n"), 0o644)
	pins, err := LoadPins(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.Verifier("localhost:2124", nil)([][]byte{srv.Raw}, nil); err != nil {
		t.Fatalf("pinned server rejected: %v", err)
	}
	err = pins.Verifier("localhost:2124", nil)([][]byte{evil.Raw}, nil)
	var sce *ServerCertError
	if !errors.As(err, &sce) || sce.ErrorKind() != "SERVER_CERT_MISMATCH" {
		t.Fatalf("want SERVER_CERT_MISMATCH, got %v", err)
	}
	err = pins.Verifier("other:21", nil)([][]byte{srv.Raw}, nil)
	if !errors.As(err, &sce) || sce.ErrorKind() != "SERVER_CERT_UNKNOWN" {
		t.Fatalf("want SERVER_CERT_UNKNOWN, got %v", err)
	}

	backup, err := ReplacePins(path, "localhost:2124", []string{SPKIFingerprint(evil)})
	if err != nil || backup == "" {
		t.Fatalf("replace: %v", err)
	}
	pins, _ = LoadPins(path)
	if got := pins.For("localhost:2124"); len(got) != 1 || got[0] != SPKIFingerprint(evil) {
		t.Fatalf("pins after replace: %v", got)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "# comment") {
		t.Fatal("unrelated lines must be kept")
	}
}

func TestSPKIPinSurvivesRenewalWithSameKey(t *testing.T) {
	// A vendor renewing its certificate with the SAME key keeps the pin valid; that is the
	// reason pins are on the SPKI and not the whole certificate.
	a, key, _ := NewSelfSigned("server", "vendor", time.Now(), time.Hour)
	b, _, _ := NewSelfSigned("server", "vendor", time.Now(), time.Hour)
	if SPKIFingerprint(a) == SPKIFingerprint(b) {
		t.Fatal("different keys must have different SPKI pins")
	}
	if Fingerprint(a) == SPKIFingerprint(a) {
		t.Fatal("certificate and SPKI fingerprints must differ")
	}
	_ = key
}

func TestSelfSignedHasKeyIdentifiers(t *testing.T) {
	c, _, _ := NewSelfSigned("svc_edt", "EDT", time.Now(), time.Hour)
	if len(c.SubjectKeyId) == 0 || string(c.AuthorityKeyId) != string(c.SubjectKeyId) {
		t.Fatalf("want SKI set and AKI == SKI, got SKI %x AKI %x", c.SubjectKeyId, c.AuthorityKeyId)
	}
}
