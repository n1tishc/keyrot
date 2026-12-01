package sshx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func mustPub(t *testing.T, raw any) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func authLine(pub ssh.PublicKey, comment string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
}

func TestKeyBits(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		name string
		pub  ssh.PublicKey
		bits int
		typ  string
	}{
		{"rsa2048", mustPub(t, &rsaKey.PublicKey), 2048, ssh.KeyAlgoRSA},
		{"ecdsa384", mustPub(t, &ecKey.PublicKey), 384, ssh.KeyAlgoECDSA384},
		{"ed25519", mustPub(t, edPub), 256, ssh.KeyAlgoED25519},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := KeyBits(c.pub); got != c.bits {
				t.Errorf("KeyBits = %d, want %d", got, c.bits)
			}
			info := Describe(c.pub, "x")
			if info.Type != c.typ {
				t.Errorf("Type = %q, want %q", info.Type, c.typ)
			}
			if !strings.HasPrefix(info.Fingerprint, "SHA256:") {
				t.Errorf("fingerprint %q not in SHA256: form", info.Fingerprint)
			}
		})
	}
}

func TestParseAuthorizedKeys(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub := mustPub(t, edPub)
	edPub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2 := mustPub(t, edPub2)

	file := strings.Join([]string{
		"# managed by keyrot",
		"",
		authLine(pub, "svc_edt@edt created=2025-01-02 host=vendor-a"),
		"this is not a key",
		`from="10.0.0.0/8",no-pty ` + authLine(pub2, "restricted"),
	}, "\n") + "\n"

	keys := ParseAuthorizedKeys([]byte(file))
	if len(keys) != 3 {
		t.Fatalf("got %d entries, want 3 (comments/blank skipped, bad line preserved)", len(keys))
	}
	if !keys[0].Valid() || keys[0].Line != 3 || keys[0].Type != ssh.KeyAlgoED25519 {
		t.Errorf("entry 0 = %+v", keys[0])
	}
	if keys[0].Comment != "svc_edt@edt created=2025-01-02 host=vendor-a" {
		t.Errorf("comment = %q", keys[0].Comment)
	}
	if keys[1].Valid() || keys[1].ParseErr == nil || keys[1].Raw != "this is not a key" {
		t.Errorf("invalid line should be preserved with ParseErr: %+v", keys[1])
	}
	if !keys[2].Valid() || len(keys[2].Options) != 2 || keys[2].Fingerprint != ssh.FingerprintSHA256(pub2) {
		t.Errorf("entry with options = %+v", keys[2])
	}
}

func TestCreatedFromComment(t *testing.T) {
	cases := []struct {
		comment string
		want    string
		ok      bool
	}{
		{"keyrot created=2026-03-04 host=vendor-a", "2026-03-04", true},
		{"created=2024-12-31", "2024-12-31", true},
		{"svc@host", "", false},
		{"notcreated=2024-01-01", "", false},
		{"created=2024-13-45", "", false},
	}
	for _, c := range cases {
		got, ok := CreatedFromComment(c.comment)
		if ok != c.ok {
			t.Errorf("%q: ok=%v want %v", c.comment, ok, c.ok)
			continue
		}
		if ok && got.Format(time.DateOnly) != c.want {
			t.Errorf("%q: got %s want %s", c.comment, got.Format(time.DateOnly), c.want)
		}
	}
}

func TestPinnedHostKeys(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub := mustPub(t, edPub)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub := mustPub(t, other)

	kh := strings.Join([]string{
		"[localhost]:2221 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		"[localhost]:2222 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherPub))),
		"@revoked [localhost]:2221 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherPub))),
	}, "\n")
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(kh), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := PinnedHostKeys(path, "localhost:2221")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || ssh.FingerprintSHA256(got[0]) != ssh.FingerprintSHA256(pub) {
		t.Fatalf("PinnedHostKeys = %v, want only vendor-a's key", got)
	}
}

func TestLoadSignerRejectsLoosePermissions(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "id")
	if err := os.WriteFile(path, pemEncode(block), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSigner(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("expected permission error, got %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "vendor.current")
	if err := os.Symlink("id", link); err != nil {
		t.Fatal(err)
	}
	signer, resolved, err := LoadSigner(link)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != path && !strings.HasSuffix(resolved, "/id") {
		t.Errorf("resolved = %s", resolved)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("type = %s", signer.PublicKey().Type())
	}
}
