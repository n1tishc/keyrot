package sshx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// DefaultTimeout bounds TCP connect + SSH handshake.
const DefaultTimeout = 10 * time.Second

// HostKeyErrorKind classifies a host key verification failure.
type HostKeyErrorKind string

const (
	HostKeyMismatch HostKeyErrorKind = "HOST_KEY_MISMATCH" // known host presented a different key
	HostKeyUnknown  HostKeyErrorKind = "HOST_KEY_UNKNOWN"  // no pinned key for this host at all
)

// HostKeyError is returned when the server's host key does not match known_hosts.
// keyrot always fails closed on it: we never send credentials to an unverified server.
type HostKeyError struct {
	Kind        HostKeyErrorKind
	Addr        string
	Presented   string   // SHA256 fingerprint the server presented
	PresentedTy string   // key type the server presented
	Expected    []string // pinned fingerprints (empty for HOST_KEY_UNKNOWN)
	KnownHosts  string
}

func (e *HostKeyError) Error() string {
	if e.Kind == HostKeyUnknown {
		return fmt.Sprintf("%s: %s presented %s %s, which is not in %s (refusing to connect)",
			e.Kind, e.Addr, e.PresentedTy, e.Presented, DisplayPath(e.KnownHosts))
	}
	return fmt.Sprintf("%s: %s presented %s %s but %s pins %s - possible MITM or an unannounced vendor "+
		"host key change (refusing to connect)",
		e.Kind, e.Addr, e.PresentedTy, e.Presented, DisplayPath(e.KnownHosts), strings.Join(e.Expected, ", "))
}

// ErrAuthFailed means the server rejected our key (as opposed to a network/host-key failure).
var ErrAuthFailed = errors.New("authentication failed: server rejected the key")

// DialConfig describes one connection attempt.
type DialConfig struct {
	Addr       string     // host:port
	User       string     // remote account
	Signer     ssh.Signer // client private key
	KnownHosts string     // path to known_hosts; required unless InsecureIgnoreHostKey
	// InsecureIgnoreHostKey disables host key verification. Only reachable via the explicit
	// --insecure-lab CLI flag.
	InsecureIgnoreHostKey bool
	Timeout               time.Duration
}

// Client is an authenticated SSH connection with a lazily opened SFTP session.
type Client struct {
	SSH  *ssh.Client
	sftp *sftp.Client
	// HostKey is the verified server host key of this connection.
	HostKey ssh.PublicKey
}

// Dial opens an SSH connection with strict host key checking against known_hosts.
func Dial(ctx context.Context, cfg DialConfig) (*Client, error) {
	if cfg.Signer == nil {
		return nil, errors.New("dial: no client key")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	var seen ssh.PublicKey
	var hostKeyCB ssh.HostKeyCallback
	var hostKeyAlgos []string
	if cfg.InsecureIgnoreHostKey {
		hostKeyCB = func(_ string, _ net.Addr, key ssh.PublicKey) error { seen = key; return nil }
	} else {
		cb, algos, err := knownHostsCallback(cfg.KnownHosts, cfg.Addr)
		if err != nil {
			return nil, err
		}
		hostKeyAlgos = algos
		hostKeyCB = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			seen = key
			return cb(hostname, remote, key)
		}
	}

	clientCfg := &ssh.ClientConfig{
		User:              cfg.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(cfg.Signer)},
		HostKeyCallback:   hostKeyCB,
		HostKeyAlgorithms: hostKeyAlgos,
		Timeout:           timeout,
	}

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", cfg.Addr, err)
	}
	// Bound the handshake too (NewClientConn has no context support).
	if deadline, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, cfg.Addr, clientCfg)
	if err != nil {
		_ = conn.Close()
		return nil, classifyHandshakeErr(err, cfg)
	}
	_ = conn.SetDeadline(time.Time{})
	return &Client{SSH: ssh.NewClient(c, chans, reqs), HostKey: seen}, nil
}

// SFTP returns the SFTP session, opening it on first use.
func (c *Client) SFTP() (*sftp.Client, error) {
	if c.sftp != nil {
		return c.sftp, nil
	}
	s, err := sftp.NewClient(c.SSH)
	if err != nil {
		return nil, fmt.Errorf("open sftp subsystem: %w", err)
	}
	c.sftp = s
	return s, nil
}

// Close closes the SFTP session and the SSH connection.
func (c *Client) Close() error {
	if c.sftp != nil {
		_ = c.sftp.Close()
	}
	return c.SSH.Close()
}

// AuthorizedKeysPath is relative to the account's home (the SFTP session's starting directory).
const AuthorizedKeysPath = ".ssh/authorized_keys"

// ReadAuthorizedKeys fetches and parses the account's authorized_keys over SFTP.
func (c *Client) ReadAuthorizedKeys() ([]AuthorizedKey, []byte, error) {
	s, err := c.SFTP()
	if err != nil {
		return nil, nil, err
	}
	f, err := s.Open(AuthorizedKeysPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", AuthorizedKeysPath, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", AuthorizedKeysPath, err)
	}
	return ParseAuthorizedKeys(data), data, nil
}

func classifyHandshakeErr(err error, cfg DialConfig) error {
	var hk *HostKeyError
	if errors.As(err, &hk) {
		return hk
	}
	// x/crypto/ssh reports auth failure as a plain error string.
	if strings.Contains(err.Error(), "unable to authenticate") {
		return fmt.Errorf("%s@%s: %w", cfg.User, cfg.Addr, ErrAuthFailed)
	}
	return fmt.Errorf("ssh handshake with %s: %w", cfg.Addr, err)
}

// knownHostsCallback builds a strict callback for addr and the list of host key algorithms
// pinned for it. Restricting HostKeyAlgorithms to what we actually pinned matters: otherwise the
// server may negotiate a key type we have no entry for, and knownhosts reports that exactly like
// a mismatch.
func knownHostsCallback(path, addr string) (ssh.HostKeyCallback, []string, error) {
	if path == "" {
		return nil, nil, errors.New("no known_hosts file configured (strict host key checking is mandatory)")
	}
	base, err := knownhosts.New(path)
	if err != nil {
		return nil, nil, fmt.Errorf("load known_hosts: %w", err)
	}
	pinned, err := PinnedHostKeys(path, addr)
	if err != nil {
		return nil, nil, err
	}
	var algos []string
	var fps []string
	for _, k := range pinned {
		algos = append(algos, algorithmsForKeyType(k.Type())...)
		fps = append(fps, ssh.FingerprintSHA256(k))
	}

	cb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			kind := HostKeyMismatch
			if len(ke.Want) == 0 {
				kind = HostKeyUnknown
			}
			return &HostKeyError{
				Kind:        kind,
				Addr:        addr,
				Presented:   ssh.FingerprintSHA256(key),
				PresentedTy: key.Type(),
				Expected:    fps,
				KnownHosts:  path,
			}
		}
		var re *knownhosts.RevokedError
		if errors.As(err, &re) {
			return fmt.Errorf("host key for %s is marked @revoked in %s", addr, path)
		}
		return err
	}
	return cb, dedupe(algos), nil
}

// PinnedHostKeys returns the known_hosts entries that match addr (plain, non-hashed entries).
func PinnedHostKeys(path, addr string) ([]ssh.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open known_hosts: %w", err)
	}
	defer f.Close()
	want := knownhosts.Normalize(addr)
	var out []ssh.PublicKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || marker != "" {
			continue
		}
		for _, h := range hosts {
			if knownhosts.Normalize(h) == want {
				out = append(out, key)
				break
			}
		}
	}
	return out, sc.Err()
}

func algorithmsForKeyType(t string) []string {
	if t == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{t}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// LoadSigner reads an unencrypted OpenSSH private key (following symlinks such as
// <endpoint>.current) and refuses keys readable by group/other.
func LoadSigner(path string) (ssh.Signer, string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve key %s: %w", path, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, "", fmt.Errorf("private key %s has mode %#o; must not be accessible by group/other (chmod 600)",
			resolved, st.Mode().Perm())
	}
	pem, err := os.ReadFile(resolved)
	if err != nil {
		return nil, "", err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, "", fmt.Errorf("parse private key %s: %w", resolved, err)
	}
	return signer, resolved, nil
}
