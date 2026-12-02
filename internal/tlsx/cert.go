// Package tlsx holds the X.509 side of keyrot: client certificates used for FTPS mutual TLS and
// AS2 message signing, certificate bundles (a partner's trust list), and pinned server
// certificates (the TLS equivalent of known_hosts).
package tlsx

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Cred is a client certificate and its private key, as stored on disk.
type Cred struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	Dir  string // directory holding cert.pem and key.pem
}

// Fingerprint is the SHA-256 of the certificate (DER), formatted like OpenSSH fingerprints.
func (c Cred) Fingerprint() string { return Fingerprint(c.Cert) }

// TLS returns the credential as a tls.Certificate.
func (c Cred) TLS() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{c.Cert.Raw}, PrivateKey: c.Key, Leaf: c.Cert}
}

// Fingerprint returns "SHA256:<base64>" over the certificate DER.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// SPKIFingerprint returns "SHA256:<base64>" over the SubjectPublicKeyInfo. Pins use the SPKI so
// that a vendor renewing its certificate with the same key does not look like an attack, while
// a new key does.
func SPKIFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// KeyType returns a short algorithm label ("ECDSA-P256", "RSA", "ED25519") and key size in bits.
func KeyType(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA-" + curveName(k.Curve), k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "ED25519", 256
	}
	return "UNKNOWN", 0
}

func curveName(c elliptic.Curve) string {
	switch c {
	case elliptic.P256():
		return "P256"
	case elliptic.P384():
		return "P384"
	case elliptic.P521():
		return "P521"
	}
	return c.Params().Name
}

// Label is a human-readable one-liner for a certificate.
func Label(c *x509.Certificate) string {
	t, bits := KeyType(c)
	if t == "RSA" {
		t = fmt.Sprintf("RSA-%d", bits)
	}
	return fmt.Sprintf("%s CN=%s (expires %s)", t, c.Subject.CommonName, c.NotAfter.UTC().Format(time.DateOnly))
}

// NewSelfSigned creates an ECDSA P-256 self-signed client certificate valid from notBefore for
// validity. Self-signed is deliberate: the partner allow-lists the exact certificate (like an
// authorized key), so removing it from their trust list is a real revocation - no CA, no CRL.
//
// Two details matter for partners running OpenSSL (vsftpd, most MFT products), which look up a
// self-signed trust anchor BY SUBJECT NAME: during the overlap the trust list holds two of our
// certificates, and without help OpenSSL may match the wrong one and reject a valid certificate
// ("self-signed certificate" / TLS alert "unknown CA"). So every certificate carries
//   - Subject and Authority Key Identifiers (AKI = SKI), which OpenSSL uses to pick the right one;
//   - a unique subject (OU = issue time + random tag), for implementations that ignore key IDs.
//
// CN stays the account name for partners that map CN to user. See docs/RUNBOOK.md (RCA).
func NewSelfSigned(commonName, org string, notBefore time.Time, validity time.Duration) (*x509.Certificate, crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	keyID := sha256.Sum256(spki)
	tmpl := &x509.Certificate{
		SubjectKeyId:   keyID[:20],
		AuthorityKeyId: keyID[:20], // self-signed: the issuer is this key
		SerialNumber:   serial,
		Subject: pkix.Name{CommonName: commonName, Organization: []string{org},
			OrganizationalUnit: []string{fmt.Sprintf("keyrot %s %x", notBefore.UTC().Format("20060102T150405Z"), serial.Bytes()[:3])}},
		NotBefore:             notBefore.Add(-5 * time.Minute).UTC(), // tolerate small clock skew
		NotAfter:              notBefore.Add(validity).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// CertPEM encodes one certificate.
func CertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// WriteCred writes cert.pem (0644) and key.pem (0600) into a new directory dir (0700).
func WriteCred(dir string, c *x509.Certificate, key crypto.Signer) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "cert.pem"), CertPEM(c), 0o644)
}

// LoadCred reads dir/cert.pem and dir/key.pem. Like LoadSigner for SSH keys, it refuses a private
// key that is readable by group or others.
func LoadCred(dir string) (Cred, error) {
	keyPath := filepath.Join(dir, "key.pem")
	st, err := os.Stat(keyPath)
	if err != nil {
		return Cred{}, fmt.Errorf("client certificate key: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return Cred{}, fmt.Errorf("client certificate key %s is mode %#o; must not be accessible by group/others (chmod 600)", keyPath, st.Mode().Perm())
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), keyPath)
	if err != nil {
		return Cred{}, fmt.Errorf("load client certificate from %s: %w", dir, err)
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return Cred{}, fmt.Errorf("client certificate key in %s is not a signing key", dir)
	}
	return Cred{Cert: pair.Leaf, Key: signer, Dir: dir}, nil
}

// BundleEntry is one PEM block of a certificate bundle (a partner's trust list).
type BundleEntry struct {
	Index    int // 1-based position in the bundle
	Cert     *x509.Certificate
	ParseErr error
}

// ParseBundle parses every PEM block. Non-certificate or corrupt blocks are kept with ParseErr
// set so an audit can report them instead of silently dropping them.
func ParseBundle(data []byte) []BundleEntry {
	var out []BundleEntry
	rest := data
	for i := 1; ; i++ {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		e := BundleEntry{Index: i}
		if b.Type != "CERTIFICATE" {
			e.ParseErr = fmt.Errorf("PEM block of type %q is not a certificate", b.Type)
		} else if c, err := x509.ParseCertificate(b.Bytes); err != nil {
			e.ParseErr = err
		} else {
			e.Cert = c
		}
		out = append(out, e)
	}
	return out
}

// EncodeBundle encodes certificates as a PEM bundle, in order.
func EncodeBundle(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		buf.Write(CertPEM(c))
	}
	return buf.Bytes()
}

// BundleCerts returns the parseable certificates of a bundle, in order.
func BundleCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for _, e := range ParseBundle(data) {
		if e.Cert != nil {
			out = append(out, e.Cert)
		}
	}
	return out
}

// BundleContains reports whether the bundle holds a certificate with this fingerprint.
func BundleContains(data []byte, fingerprint string) bool {
	for _, c := range BundleCerts(data) {
		if Fingerprint(c) == fingerprint {
			return true
		}
	}
	return false
}

// ErrEmptyTrust is returned instead of producing an empty trust list. An empty list does not
// mean "trust nobody new" on every server - vsftpd, for one, then refuses to start TLS at all,
// which is an outage for every account on the vendor's server.
var ErrEmptyTrust = errors.New("refusing to write an empty trust list")
