package sshx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestReplacePinnedHostKeys(t *testing.T) {
	oldA, oldA2, otherHost, newA := newPub(t), newPub(t), newPub(t), newPub(t)
	line := func(h string, k ssh.PublicKey) string {
		return h + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	content := strings.Join([]string{
		"# lab known_hosts",
		line("[localhost]:2221", oldA),
		line("[localhost]:2222", otherHost),
		line("[localhost]:2221", oldA2),
		"",
	}, "\n")
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, backup, err := ReplacePinnedHostKeys(path, "localhost:2221", []ssh.PublicKey{newA})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Errorf("removed = %v", removed)
	}
	if b, _ := os.ReadFile(backup); string(b) != content {
		t.Error("backup does not hold the original file")
	}
	pinned, err := PinnedHostKeys(path, "localhost:2221")
	if err != nil {
		t.Fatal(err)
	}
	if len(pinned) != 1 || ssh.FingerprintSHA256(pinned[0]) != ssh.FingerprintSHA256(newA) {
		t.Fatalf("pinned = %v", pinned)
	}
	other, _ := PinnedHostKeys(path, "localhost:2222")
	if len(other) != 1 || ssh.FingerprintSHA256(other[0]) != ssh.FingerprintSHA256(otherHost) {
		t.Fatal("other host's pin was disturbed")
	}
	if b, _ := os.ReadFile(path); !strings.HasPrefix(string(b), "# lab known_hosts\n") {
		t.Error("comment line not preserved")
	}
}
