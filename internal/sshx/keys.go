// Package sshx contains SSH/SFTP helpers: authorized_keys parsing, key fingerprinting,
// key generation and strictly host-key-checked connections.
package sshx

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// KeyInfo describes a public key the way an operator thinks about it.
type KeyInfo struct {
	Type        string // ssh wire type, e.g. "ssh-ed25519", "ssh-rsa"
	Bits        int    // RSA modulus size, ECDSA curve size, 256 for ed25519
	Fingerprint string // "SHA256:<base64>" - same format as `ssh-keygen -lf`
	Comment     string
}

// Describe returns type/bits/fingerprint for a parsed public key.
func Describe(pub ssh.PublicKey, comment string) KeyInfo {
	return KeyInfo{
		Type:        pub.Type(),
		Bits:        KeyBits(pub),
		Fingerprint: ssh.FingerprintSHA256(pub),
		Comment:     comment,
	}
}

// KeyBits returns the security-relevant size of a public key in bits.
// The fingerprint is a SHA-256 hash of the wire-format public key blob; it says nothing about
// strength, which is why the size has to be read out of the key material itself.
func KeyBits(pub ssh.PublicKey) int {
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return 0 // certificates, security keys etc.
	}
	switch k := cpk.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

// AuthorizedKey is one line of an authorized_keys file.
type AuthorizedKey struct {
	Line    int      // 1-based line number in the file
	Raw     string   // the original line, preserved verbatim when the file is rewritten
	Options []string // e.g. from="10.0.0.0/8",no-pty
	Key     ssh.PublicKey
	KeyInfo
	ParseErr error // non-nil for lines that are not valid keys (they are preserved, never dropped)
}

// Valid reports whether the line held a parseable key.
func (a AuthorizedKey) Valid() bool { return a.ParseErr == nil && a.Key != nil }

// ParseAuthorizedKeys parses an authorized_keys file. Blank lines and comments are skipped;
// lines that fail to parse are returned with ParseErr set so callers can report them and
// so that rewrites never silently delete something the vendor put there.
func ParseAuthorizedKeys(data []byte) []AuthorizedKey {
	var out []AuthorizedKey
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		ak := AuthorizedKey{Line: n, Raw: raw}
		if err != nil {
			ak.ParseErr = fmt.Errorf("line %d: %w", n, err)
		} else {
			ak.Key = pub
			ak.Options = opts
			ak.KeyInfo = Describe(pub, comment)
		}
		out = append(out, ak)
	}
	return out
}

var createdTag = regexp.MustCompile(`(?:^|\s)created=(\d{4}-\d{2}-\d{2})(?:\s|$)`)

// CreatedFromComment extracts a `created=YYYY-MM-DD` tag from a key comment.
// authorized_keys has no timestamp field, so keyrot stamps one into the comment of every key it
// generates; for legacy keys we fall back to the first time keyrot saw the key.
func CreatedFromComment(comment string) (time.Time, bool) {
	m := createdTag.FindStringSubmatch(comment)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", m[1])
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
