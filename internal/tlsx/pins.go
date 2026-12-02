package tlsx

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Pins is the TLS equivalent of known_hosts: one "<host:port> SHA256:<spki>" line per trusted
// server key. A server is trusted if the SPKI of its leaf certificate matches any pin for its
// address. CA validation is deliberately not used: B2B partners routinely present self-signed
// or private-CA certificates, and a pin is what was agreed out of band.
type Pins struct {
	Path    string
	entries map[string][]string // addr -> pins
}

// LoadPins reads a pin file. A missing file is an empty pin set (every server is then unknown).
func LoadPins(path string) (*Pins, error) {
	p := &Pins{Path: path, entries: map[string][]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[1], "SHA256:") {
			return nil, fmt.Errorf("%s:%d: want \"<host:port> SHA256:<spki-hash>\"", path, n)
		}
		p.entries[f[0]] = append(p.entries[f[0]], f[1])
	}
	return p, sc.Err()
}

// For returns the pins for addr.
func (p *Pins) For(addr string) []string { return p.entries[addr] }

// ServerCertError says the server presented a certificate that is not pinned for its address.
type ServerCertError struct {
	Addr        string
	Presented   string // SPKI fingerprint of the presented leaf
	Subject     string
	NotAfter    time.Time
	Want        []string // pinned fingerprints (empty = unknown server)
	PinFilePath string
}

func (e *ServerCertError) Error() string {
	if len(e.Want) == 0 {
		return fmt.Sprintf("no pinned server certificate for %s (presented %s, %q); obtain the vendor's pin out of band - refusing to connect",
			e.Addr, e.Presented, e.Subject)
	}
	return fmt.Sprintf("SERVER CERTIFICATE KEY CHANGED for %s: presented %s (%q), pinned %s - possible man-in-the-middle; refusing to connect",
		e.Addr, e.Presented, e.Subject, strings.Join(e.Want, ", "))
}

// ErrorKind is the audit error kind for this failure (see sshx.ErrorKind).
func (e *ServerCertError) ErrorKind() string {
	if len(e.Want) == 0 {
		return "SERVER_CERT_UNKNOWN"
	}
	return "SERVER_CERT_MISMATCH"
}

// Verifier returns a tls.Config.VerifyPeerCertificate function that enforces the pins for addr.
// Use it together with InsecureSkipVerify=true (which only disables CA-chain checks; this
// callback still runs on every handshake and fails it on a mismatch).
func (p *Pins) Verifier(addr string, seen *x509.Certificate) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("server presented no certificate")
		}
		leaf, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		if seen != nil {
			*seen = *leaf
		}
		got := SPKIFingerprint(leaf)
		for _, w := range p.For(addr) {
			if w == got {
				return nil
			}
		}
		return &ServerCertError{Addr: addr, Presented: got, Subject: leaf.Subject.CommonName,
			NotAfter: leaf.NotAfter, Want: p.For(addr), PinFilePath: p.Path}
	}
}

// ReplacePins atomically replaces every pin for addr with pins, keeping a timestamped backup of
// the previous file. Used by `keyrot hostkey accept` after out-of-band confirmation.
func ReplacePins(path, addr string, pins []string) (backup string, err error) {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var buf bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(old))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 1 && f[0] == addr {
			continue
		}
		buf.WriteString(sc.Text() + "\n")
	}
	for _, p := range pins {
		fmt.Fprintf(&buf, "%s %s\n", addr, p)
	}
	if len(old) > 0 {
		backup = fmt.Sprintf("%s.%s.bak", path, time.Now().UTC().Format("20060102T150405Z"))
		if err := os.WriteFile(backup, old, 0o644); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tls_pins.*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return backup, os.Rename(tmp.Name(), path)
}
