package certrot

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// CommandPartner reaches a partner's trust list through an operator-supplied command:
//
//	<cmd...> get         print the current trust list (PEM bundle) on stdout
//	<cmd...> put <file>  replace the trust list with the bundle in <file>, atomically
//
// In the lab this is a script that edits the vendor container (standing in for the vendor's
// operations team). In production it wraps whatever the partner offers: an MFT admin API, an AS2
// server's REST API, or a ticket that a human completes - keyrot still verifies the result.
type CommandPartner struct {
	Argv    []string // command and fixed leading arguments
	Dir     string   // working directory (inventory directory)
	Timeout time.Duration
}

func (p CommandPartner) run(ctx context.Context, args ...string) ([]byte, error) {
	if len(p.Argv) == 0 {
		return nil, fmt.Errorf("no trust_exchange command configured")
	}
	t := p.Timeout
	if t == 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Argv[0], append(append([]string{}, p.Argv[1:]...), args...)...)
	cmd.Dir = p.Dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("trust_exchange %s: %s", args[0], msg)
	}
	return stdout.Bytes(), nil
}

// Get returns the partner's trust list.
func (p CommandPartner) Get(ctx context.Context) ([]byte, error) { return p.run(ctx, "get") }

// Put hands the new trust list to the partner command via a private temp file.
func (p CommandPartner) Put(ctx context.Context, bundle []byte) error {
	if len(tlsx.BundleCerts(bundle)) == 0 {
		return tlsx.ErrEmptyTrust
	}
	f, err := os.CreateTemp("", "keyrot-trust-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(bundle); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = p.run(ctx, "put", f.Name())
	return err
}

// FileStore keeps client certificates on disk:
//
//	<keys_dir>/<endpoint>/cert-<timestamp>/{cert.pem,key.pem}
//	<keys_dir>/<endpoint>.current -> <endpoint>/cert-... (relative symlink; jobs follow it)
type FileStore struct {
	KeysDir    string
	Endpoint   string
	CommonName string
	Org        string
	Validity   time.Duration
}

func (s FileStore) pointer() rotate.FileKeys {
	return rotate.FileKeys{KeysDir: s.KeysDir, Endpoint: s.Endpoint}
}

// Current loads the certificate the endpoint currently uses.
func (s FileStore) Current() (tlsx.Cred, error) {
	// Resolve the pointer so Cred.Dir names the real directory (rollback repoints to it).
	link := filepath.Join(s.KeysDir, s.Endpoint+".current")
	dir, err := os.Readlink(link)
	if err != nil {
		return tlsx.Cred{}, fmt.Errorf("client certificate pointer: %w", err)
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(s.KeysDir, dir)
	}
	return tlsx.LoadCred(dir)
}

// Generate creates a new certificate directory (never reusing an existing one).
func (s FileStore) Generate(now time.Time) (tlsx.Cred, error) {
	cert, key, err := tlsx.NewSelfSigned(s.CommonName, s.Org, now, s.Validity)
	if err != nil {
		return tlsx.Cred{}, err
	}
	suffix := make([]byte, 2)
	_, _ = rand.Read(suffix)
	dir := filepath.Join(s.KeysDir, s.Endpoint, fmt.Sprintf("cert-%s-%x", now.UTC().Format("20060102T150405Z"), suffix))
	if _, err := os.Stat(dir); err == nil {
		return tlsx.Cred{}, fmt.Errorf("%s already exists", dir)
	}
	if err := tlsx.WriteCred(dir, cert, key); err != nil {
		return tlsx.Cred{}, err
	}
	return tlsx.Cred{Cert: cert, Key: key, Dir: dir}, nil
}

// Point atomically repoints <endpoint>.current at dir.
func (s FileStore) Point(dir string) (string, error) { return s.pointer().Point(dir) }

// Discard deletes a generated certificate that never went into service.
func (s FileStore) Discard(dir string) error { return os.RemoveAll(dir) }
