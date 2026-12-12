package rotate

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/sshx"
)

// TestFileKeysGeneratesRSAForVendors: some vendors accept only RSA; the caller picks the size
// (never below policy), FileKeys makes it in the usual layout.
func TestFileKeysGeneratesRSAForVendors(t *testing.T) {
	k := FileKeys{KeysDir: t.TempDir(), Endpoint: "bering", Type: "rsa-4096"}
	s, path, err := k.Generate("keyrot test")
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicKey().Type() != ssh.KeyAlgoRSA || sshx.KeyBits(s.PublicKey()) != 4096 || !strings.HasPrefix(filepath.Base(path), "id_rsa_") {
		t.Fatalf("got %s %d bits at %s", s.PublicKey().Type(), sshx.KeyBits(s.PublicKey()), path)
	}
	for _, bad := range []string{"rsa-1024", "rsa-x", "dsa"} {
		if _, _, err := (FileKeys{KeysDir: t.TempDir(), Endpoint: "x", Type: bad}).Generate("c"); err == nil {
			t.Errorf("key type %q accepted", bad)
		}
	}
}
