package rotate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/sshx"
)

// DialFunc opens an authenticated SSH connection to the endpoint with signer.
type DialFunc func(ctx context.Context, signer ssh.Signer) (*sshx.Client, error)

// ---------------------------------------------------------------------------------------------
// AuthorizedKeysServer: Server implementation that edits ~/.ssh/authorized_keys over SFTP.

// AuthorizedKeysServer edits authorized_keys over an SFTP control session.
type AuthorizedKeysServer struct {
	c        *sshx.Client
	endpoint string
	runID    string
	localDir string // local backup directory
}

// OpenAuthorizedKeysServer returns an OpenServerFunc for the given endpoint.
func OpenAuthorizedKeysServer(dial DialFunc, endpoint, runID, localBackupDir string) OpenServerFunc {
	return func(ctx context.Context, signer ssh.Signer) (Server, error) {
		c, err := dial(ctx, signer)
		if err != nil {
			return nil, err
		}
		return &AuthorizedKeysServer{c: c, endpoint: endpoint, runID: runID, localDir: localBackupDir}, nil
	}
}

// Preflight fails if any path sshd StrictModes checks is group/world-writable. Editing keys on
// such an account is pointless: sshd will refuse every key, including the new one.
func (s *AuthorizedKeysServer) Preflight(_ context.Context) error {
	_, paths, err := s.c.StrictModesPaths()
	if err != nil {
		return err
	}
	sc, err := s.c.SFTP()
	if err != nil {
		return err
	}
	for _, p := range paths {
		st, err := sc.Lstat(p)
		if err != nil {
			return fmt.Errorf("stat %s: %w", p, err)
		}
		if m := st.Mode().Perm(); m&0o022 != 0 {
			return fmt.Errorf("%w: %s is mode %#o; sshd StrictModes would reject all keys (fix: chmod go-w %s)",
				sshx.ErrInsecurePermissions, p, m, p)
		}
	}
	return nil
}

// Snapshot reads authorized_keys and its mode (read-only).
func (s *AuthorizedKeysServer) Snapshot(_ context.Context) (Snapshot, error) {
	content, mode, err := s.c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Content: content, Mode: mode}, nil
}

// Backup saves the snapshot next to authorized_keys on the server and in the local state dir.
func (s *AuthorizedKeysServer) Backup(_ context.Context, snap Snapshot) (string, error) {
	remote := fmt.Sprintf("%s.keyrot-bak-%s", sshx.AuthorizedKeysPath, s.runID)
	if err := s.c.WriteFileAtomic(remote, snap.Content, 0o600); err != nil {
		return "", fmt.Errorf("remote backup: %w", err)
	}
	local := filepath.Join(s.localDir, s.endpoint, s.runID+".authorized_keys")
	if err := os.MkdirAll(filepath.Dir(local), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(local, snap.Content, 0o600); err != nil {
		return "", fmt.Errorf("local backup: %w", err)
	}
	return fmt.Sprintf("~/%s (remote), %s (local)", remote, sshx.DisplayPath(local)), nil
}

// Add appends pub (idempotent) and verifies it landed.
func (s *AuthorizedKeysServer) Add(_ context.Context, pub ssh.PublicKey, comment string) error {
	return s.edit(func(cur []byte) ([]byte, error) {
		return sshx.AppendKey(cur, pub, comment), nil
	}, func(after []byte) error {
		if !sshx.ContainsKey(after, ssh.FingerprintSHA256(pub)) {
			return errors.New("new key not present after write")
		}
		return nil
	})
}

// Remove deletes every entry for fingerprint and verifies it is gone.
func (s *AuthorizedKeysServer) Remove(_ context.Context, fingerprint string) error {
	return s.edit(func(cur []byte) ([]byte, error) {
		out, n := sshx.RemoveKey(cur, fingerprint)
		if n == 0 {
			return nil, fmt.Errorf("key %s not found in authorized_keys", fingerprint)
		}
		return out, nil
	}, func(after []byte) error {
		if sshx.ContainsKey(after, fingerprint) {
			return errors.New("old key still present after write")
		}
		return nil
	})
}

// Restore writes the snapshot back byte-for-byte with its original mode.
func (s *AuthorizedKeysServer) Restore(_ context.Context, snap Snapshot) error {
	if err := s.c.WriteFileAtomic(sshx.AuthorizedKeysPath, snap.Content, snap.Mode); err != nil {
		return err
	}
	after, _, err := s.c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(after, snap.Content) {
		return errors.New("authorized_keys differs from snapshot after restore")
	}
	return nil
}

// Close closes the control session.
func (s *AuthorizedKeysServer) Close() error { return s.c.Close() }

// edit is read-modify-write with an atomic replace that preserves the file's mode.
func (s *AuthorizedKeysServer) edit(change func([]byte) ([]byte, error), verify func([]byte) error) error {
	cur, mode, err := s.c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		return err
	}
	next, err := change(cur)
	if err != nil {
		return err
	}
	if err := s.c.WriteFileAtomic(sshx.AuthorizedKeysPath, next, mode); err != nil {
		return err
	}
	after, _, err := s.c.ReadFile(sshx.AuthorizedKeysPath)
	if err != nil {
		return err
	}
	return verify(after)
}

// ---------------------------------------------------------------------------------------------
// SSHProber: Prober implementation using fresh SSH connections.

// SSHProber verifies keys with brand-new connections.
type SSHProber struct {
	Dial DialFunc
	// PayloadBytes is the size of the verification transfer (default 64 KiB).
	PayloadBytes int
	// RejectWithin keeps retrying ExpectRejected for this long, for backends where revocation
	// propagates asynchronously (e.g. AWS Transfer Family). Zero = single attempt.
	RejectWithin time.Duration
}

// VerifyTransfer connects with signer and round-trips a file.
func (p SSHProber) VerifyTransfer(ctx context.Context, signer ssh.Signer, tag string) (sshx.TransferProof, error) {
	c, err := p.Dial(ctx, signer)
	if err != nil {
		return sshx.TransferProof{}, err
	}
	defer c.Close()
	n := p.PayloadBytes
	if n == 0 {
		n = 64 << 10
	}
	return c.VerifyTransfer(tag, n)
}

// VerifyAuth connects with signer and disconnects.
func (p SSHProber) VerifyAuth(ctx context.Context, signer ssh.Signer) error {
	c, err := p.Dial(ctx, signer)
	if err != nil {
		return err
	}
	return c.Close()
}

// ExpectRejected succeeds only when the server rejects signer at authentication. Any other
// failure (timeout, host key) is inconclusive and therefore an error.
func (p SSHProber) ExpectRejected(ctx context.Context, signer ssh.Signer) error {
	deadline := time.Now().Add(p.RejectWithin)
	for {
		err := p.expectRejectedOnce(ctx, signer)
		if err == nil || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}

func (p SSHProber) expectRejectedOnce(ctx context.Context, signer ssh.Signer) error {
	c, err := p.Dial(ctx, signer)
	if err == nil {
		_ = c.Close()
		return errors.New("still ACCEPTED by the server after revocation")
	}
	if sshx.ErrorKind(err) == sshx.KindAuthFailed {
		return nil
	}
	return fmt.Errorf("revocation inconclusive (expected an authentication rejection): %w", err)
}

// ---------------------------------------------------------------------------------------------
// FileKeys: ClientKeys implementation on the local filesystem.
//
//	<keys_dir>/<endpoint>/id_ed25519_<timestamp>   private key, 0600
//	<keys_dir>/<endpoint>.current -> <endpoint>/... relative symlink = the key jobs use

// FileKeys manages client keys for one endpoint.
type FileKeys struct {
	KeysDir  string
	Endpoint string
	Now      func() time.Time
	// Type of key Generate makes: "" or "ed25519" (default), or "rsa-<bits>" for a vendor that
	// accepts only RSA (never below the policy minimum: the caller checks).
	Type string
}

func (k FileKeys) link() string { return filepath.Join(k.KeysDir, k.Endpoint+".current") }

// Current loads the key the endpoint currently uses.
func (k FileKeys) Current() (ssh.Signer, string, error) {
	return sshx.LoadSigner(k.link())
}

// Generate creates a new key of k.Type (default ed25519), never overwriting an existing file.
func (k FileKeys) Generate(comment string) (ssh.Signer, string, error) {
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	var priv any
	prefix := "id_ed25519"
	switch {
	case k.Type == "" || k.Type == "ed25519":
		_, p, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		priv = p
	case strings.HasPrefix(k.Type, "rsa-"):
		bits, err := strconv.Atoi(strings.TrimPrefix(k.Type, "rsa-"))
		if err != nil || bits < 2048 || bits > 16384 {
			return nil, "", fmt.Errorf("key type %q: want rsa-<bits>", k.Type)
		}
		p, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, "", err
		}
		priv, prefix = p, "id_rsa"
	default:
		return nil, "", fmt.Errorf("unknown key type %q (ed25519, rsa-<bits>)", k.Type)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", err
	}
	suffix := make([]byte, 2)
	_, _ = rand.Read(suffix)
	dir := filepath.Join(k.KeysDir, k.Endpoint)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s_%s_%x", prefix, now().UTC().Format("20060102T150405Z"), suffix))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, "", err
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, "", err
	}
	if err := f.Close(); err != nil {
		return nil, "", err
	}
	pubLine := sshx.AuthorizedKeyLine(signer.PublicKey(), comment) + "\n"
	if err := os.WriteFile(path+".pub", []byte(pubLine), 0o644); err != nil {
		return nil, "", err
	}
	return signer, path, nil
}

// Point atomically repoints <endpoint>.current at path (symlink + rename(2)), so a job reading
// the pointer sees either the old key or the new key, never a missing file.
func (k FileKeys) Point(path string) (string, error) {
	link := k.link()
	prev, err := os.Readlink(link)
	if err == nil && !filepath.IsAbs(prev) {
		prev = filepath.Join(k.KeysDir, prev)
	}
	rel, err := filepath.Rel(k.KeysDir, path)
	if err != nil {
		return "", err
	}
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(rel, tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return prev, nil
}

// Discard deletes a generated key that never went into service.
func (k FileKeys) Discard(path string) error {
	err1 := os.Remove(path)
	err2 := os.Remove(path + ".pub")
	if errors.Is(err1, os.ErrNotExist) {
		err1 = nil
	}
	if errors.Is(err2, os.ErrNotExist) {
		err2 = nil
	}
	return errors.Join(err1, err2)
}
