package sshx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// probeAlgorithms are the host key algorithms FetchHostKeys asks for, one handshake each.
var probeAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512,
}

var errCaptured = errors.New("host key captured")

// FetchHostKeys collects every host key a server offers WITHOUT trusting any of them: one key
// exchange per algorithm, aborted right after the server proves possession of its host key and
// before any client credentials are sent. The result is only for comparing against fingerprints
// obtained out of band.
func FetchHostKeys(ctx context.Context, addr string) ([]ssh.PublicKey, error) {
	var out []ssh.PublicKey
	var lastErr error
	for _, algo := range probeAlgorithms {
		k, err := fetchOne(ctx, addr, algo)
		if err != nil {
			lastErr = err
			continue
		}
		if k != nil {
			out = append(out, k)
		}
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

func fetchOne(ctx context.Context, addr, algo string) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "keyrot-hostkey-probe",
		HostKeyAlgorithms: []string{algo},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errCaptured
		},
		Timeout: DefaultTimeout,
	}
	dctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(DefaultTimeout))
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if got != nil {
		return got, nil
	}
	if err != nil && strings.Contains(err.Error(), "no common algorithm") {
		return nil, nil // server simply doesn't have this key type
	}
	return nil, err
}

// ReplacePinnedHostKeys rewrites known_hosts so that addr is pinned to exactly keys. All other
// lines are preserved verbatim. The previous file is saved next to it, and the write is atomic.
func ReplacePinnedHostKeys(path, addr string, keys []ssh.PublicKey) (removed []string, backup string, err error) {
	orig, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	want := knownhosts.Normalize(addr)
	var b bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(orig))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if marker, hosts, key, _, _, perr := ssh.ParseKnownHosts([]byte(trimmed)); perr == nil && marker == "" {
				match := false
				for _, h := range hosts {
					if knownhosts.Normalize(h) == want {
						match = true
					}
				}
				if match {
					removed = append(removed, ssh.FingerprintSHA256(key))
					continue
				}
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return nil, "", err
	}
	for _, k := range keys {
		b.WriteString(knownhosts.Line([]string{addr}, k))
		b.WriteByte('\n')
	}

	if len(orig) > 0 {
		backup = fmt.Sprintf("%s.bak-%s", path, time.Now().UTC().Format("20060102T150405Z"))
		if err := os.WriteFile(backup, orig, 0o644); err != nil {
			return nil, "", fmt.Errorf("backup known_hosts: %w", err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".known_hosts.*")
	if err != nil {
		return nil, "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b.Bytes()); err != nil {
		tmp.Close()
		return nil, "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return nil, "", err
	}
	if err := tmp.Close(); err != nil {
		return nil, "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, "", err
	}
	return removed, backup, nil
}
