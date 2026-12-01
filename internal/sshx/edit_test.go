package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return mustPub(t, p)
}

func TestAppendKey(t *testing.T) {
	a, b := newPub(t), newPub(t)
	orig := []byte("# vendor managed\n" + authLine(a, "old")) // no trailing newline

	out := AppendKey(orig, b, "keyrot created=2026-12-01 host=vendor-a")
	if !strings.HasPrefix(string(out), string(orig)+"\n") {
		t.Fatalf("original content not preserved / newline not inserted:\n%s", out)
	}
	if !ContainsKey(out, ssh.FingerprintSHA256(a)) || !ContainsKey(out, ssh.FingerprintSHA256(b)) {
		t.Fatal("both keys should be present (overlap)")
	}
	if again := AppendKey(out, b, "dup"); string(again) != string(out) {
		t.Fatal("AppendKey must be idempotent")
	}
	if got := string(AppendKey(nil, b, "c")); strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, " c\n") {
		t.Fatalf("append to empty = %q", got)
	}
}

func TestRemoveKeyPreservesEverythingElse(t *testing.T) {
	keep, drop := newPub(t), newPub(t)
	content := strings.Join([]string{
		"# header comment",
		`from="10.0.0.0/8" ` + authLine(keep, "vendor monitoring"),
		authLine(drop, "old key"),
		"garbage line kept verbatim",
		`no-pty ` + authLine(drop, "same key again with options"),
		"",
	}, "\n")
	out, n := RemoveKey([]byte(content), ssh.FingerprintSHA256(drop))
	if n != 2 {
		t.Fatalf("removed %d, want 2", n)
	}
	want := strings.Join([]string{
		"# header comment",
		`from="10.0.0.0/8" ` + authLine(keep, "vendor monitoring"),
		"garbage line kept verbatim",
		"",
	}, "\n")
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if _, n := RemoveKey(out, "SHA256:nope"); n != 0 {
		t.Fatal("removing an absent key should be a no-op")
	}
}
