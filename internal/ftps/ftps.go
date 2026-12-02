// Package ftps is keyrot's explicit-FTPS client (RFC 4217: AUTH TLS on the control connection,
// PROT P on data connections) with mutual TLS: the client authenticates with a certificate as
// well as a password, and the server's certificate must match a pin.
package ftps

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"path"
	"strings"
	"time"

	"github.com/jlaffaye/ftp"

	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// UploadDir is where verification transfers are written (relative to the login directory).
const UploadDir = "upload"

// Endpoint is how to reach and log in to one FTPS account.
type Endpoint struct {
	Addr     string // host:port of the control connection
	Host     string // TLS server name (also the session-cache key, see Dial)
	User     string
	Password string
	Pins     *tlsx.Pins
	Timeout  time.Duration
}

// Client is a logged-in FTPS session.
type Client struct {
	conn       *ftp.ServerConn
	ServerCert x509.Certificate // leaf presented by the server (already checked against the pins)
}

// Dial connects, upgrades to TLS presenting cred, verifies the server pin and logs in.
//
// A rejected client certificate surfaces as sshx.ErrAuthFailed, so that it is reported exactly
// like a rejected SSH key.
func Dial(ctx context.Context, ep Endpoint, cred tlsx.Cred) (*Client, error) {
	timeout := ep.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	c := &Client{}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cred.TLS()},
		// CA-chain checks off, pin check on: VerifyPeerCertificate runs on every handshake
		// (control AND data connections) and fails closed on anything but a pinned key.
		InsecureSkipVerify:    true, //nolint:gosec // replaced by the SPKI pin check below
		VerifyPeerCertificate: ep.Pins.Verifier(ep.Addr, &c.ServerCert),
		MinVersion:            tls.VersionTLS12,
		// Data connections must resume the control connection's TLS session (vsftpd
		// require_ssl_reuse, a common hardening setting that stops data-connection hijacking).
		// Go keys its session cache by ServerName, so it must be the same for both connections.
		ServerName:         ep.Host,
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	conn, err := ftp.Dial(ep.Addr, ftp.DialWithContext(ctx), ftp.DialWithTimeout(timeout),
		ftp.DialWithExplicitTLS(cfg))
	if err != nil {
		return nil, classify(err)
	}
	if err := conn.Login(ep.User, ep.Password); err != nil {
		_ = conn.Quit()
		return nil, classify(err)
	}
	c.conn = conn
	return c, nil
}

// classify maps a TLS alert from the server (it refused our certificate) or a 530 to
// ErrAuthFailed, keeping pin errors and network errors as they are.
func classify(err error) error {
	var sce *tlsx.ServerCertError
	if errors.As(err, &sce) {
		return err
	}
	if IsCertRejected(err) {
		return fmt.Errorf("%w: client certificate rejected by server (%v)", sshx.ErrAuthFailed, err)
	}
	var tp *textproto.Error
	if errors.As(err, &tp) && tp.Code == ftp.StatusNotLoggedIn {
		return fmt.Errorf("%w: login refused (%v)", sshx.ErrAuthFailed, err)
	}
	return err
}

// IsCertRejected reports whether err is the server refusing our client certificate during the
// TLS handshake (a TLS alert it sent us), as opposed to a network failure.
func IsCertRejected(err error) bool {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" {
		return true
	}
	return strings.Contains(err.Error(), "remote error: tls:")
}

// Close ends the session.
func (c *Client) Close() error { return c.conn.Quit() }

// TransferProof is evidence that a certificate can move a file, not merely log in.
type TransferProof = sshx.TransferProof

// VerifyTransfer uploads a random payload, downloads it, compares SHA-256 and deletes it - over
// TLS-protected data connections (PROT P), like the real job.
func (c *Client) VerifyTransfer(tag string, size int) (TransferProof, error) {
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		return TransferProof{}, err
	}
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	remote := path.Join(UploadDir, fmt.Sprintf(".keyrot-verify-%s-%x", tag, suffix))
	proof := TransferProof{RemotePath: remote, Bytes: size, SHA256: want}

	if err := c.conn.Stor(remote, bytes.NewReader(payload)); err != nil {
		return proof, fmt.Errorf("upload %s: %w", remote, err)
	}
	defer func() { _ = c.conn.Delete(remote) }()
	r, err := c.conn.Retr(remote)
	if err != nil {
		return proof, fmt.Errorf("download %s: %w", remote, err)
	}
	h := sha256.New()
	_, err = io.Copy(h, r)
	if cerr := r.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return proof, fmt.Errorf("download %s: %w", remote, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return proof, fmt.Errorf("checksum mismatch after round trip: sent %s, got %s", want, got)
	}
	if err := c.conn.Delete(remote); err != nil {
		return proof, fmt.Errorf("delete %s: %w", remote, err)
	}
	return proof, nil
}

// FetchServerCert connects without presenting a client certificate and without trusting the
// server, only to read the certificate it presents (for `keyrot hostkey show`). The handshake
// is aborted as soon as the certificate is seen, before any credential is sent.
func FetchServerCert(ctx context.Context, addr, host string) (*x509.Certificate, error) {
	var seen *x509.Certificate
	errSeen := errors.New("certificate captured")
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // we only read the certificate, then abort
		ServerName:         host,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				seen, _ = x509.ParseCertificate(raw[0])
			}
			return errSeen
		},
	}
	conn, err := ftp.Dial(addr, ftp.DialWithContext(ctx), ftp.DialWithTimeout(10*time.Second), ftp.DialWithExplicitTLS(cfg))
	if err == nil {
		_ = conn.Quit()
	}
	if seen != nil {
		return seen, nil
	}
	if err == nil {
		err = errors.New("server presented no certificate")
	}
	return nil, err
}

// Prober verifies certificates against one FTPS endpoint with fresh sessions (certrot.Prober).
type Prober struct {
	Endpoint Endpoint
	Payload  int // bytes per verification transfer (default 4096)
}

// VerifyTransfer logs in with cred and round-trips a file.
func (p Prober) VerifyTransfer(ctx context.Context, cred tlsx.Cred, tag string) (string, error) {
	c, err := Dial(ctx, p.Endpoint, cred)
	if err != nil {
		return "", err
	}
	defer c.Close()
	size := p.Payload
	if size == 0 {
		size = 4096
	}
	proof, err := c.VerifyTransfer(tag, size)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d bytes round-tripped over FTPS (PROT P), sha256 %s…", proof.Bytes, proof.SHA256[:12]), nil
}

// ExpectRejected succeeds only if the server refuses cred during the TLS handshake. Network
// errors, pin failures and successful logins all fail the check.
func (p Prober) ExpectRejected(ctx context.Context, cred tlsx.Cred) error {
	c, err := Dial(ctx, p.Endpoint, cred)
	if err == nil {
		c.Close()
		return errors.New("still accepted by the server (expected rejection)")
	}
	if errors.Is(err, sshx.ErrAuthFailed) && IsCertRejected(err) {
		return nil
	}
	return fmt.Errorf("could not confirm rejection (connection failed for another reason): %w", err)
}
