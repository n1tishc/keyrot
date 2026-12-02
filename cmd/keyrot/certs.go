package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/certrot"
	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/ftps"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// Helpers for certificate endpoints (protocol ftps / as2).

func certStore(inv *inventory.Inventory, e inventory.Endpoint) certrot.FileStore {
	return certrot.FileStore{
		KeysDir:    inv.KeysDir(),
		Endpoint:   e.Name,
		CommonName: e.Account,
		Org:        "EDT platform",
		Validity:   time.Duration(inv.Policy.CertValidityDays) * 24 * time.Hour,
	}
}

func partnerFor(inv *inventory.Inventory, e inventory.Endpoint) certrot.CommandPartner {
	argv := append([]string(nil), e.TrustExchange...)
	if len(argv) > 0 && strings.Contains(argv[0], "/") {
		argv[0] = inv.Path(argv[0]) // relative script paths resolve against the inventory file
	}
	return certrot.CommandPartner{Argv: argv, Dir: inv.Path(".")}
}

// readSecretFile reads a password file, refusing one that group/others can read (same rule as
// private keys: a readable secret is a leaked secret).
func readSecretFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is mode %#o; must not be accessible by group/others (chmod 600)", sshx.DisplayPath(path), st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func ftpsEndpoint(inv *inventory.Inventory, e inventory.Endpoint) (ftps.Endpoint, error) {
	pw, err := readSecretFile(inv.Path(e.PasswordFile))
	if err != nil {
		return ftps.Endpoint{}, fmt.Errorf("ftps password: %w", err)
	}
	pins, err := tlsx.LoadPins(inv.TLSPinsPath())
	if err != nil {
		return ftps.Endpoint{}, err
	}
	return ftps.Endpoint{Addr: e.Addr(), Host: e.Host, User: e.Account, Password: pw, Pins: pins}, nil
}

// dialFTPS logs in with cred and records server-certificate pin failures as security events,
// exactly like SSH host key failures.
func dialFTPS(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint, cred tlsx.Cred) (*ftps.Client, error) {
	ep, err := ftpsEndpoint(inv, e)
	if err != nil {
		return nil, err
	}
	c, err := ftps.Dial(ctx, ep, cred)
	logServerCertEvent(inv, e, err)
	return c, err
}

// certProber builds the verification prober for a certificate endpoint.
func certProber(inv *inventory.Inventory, e inventory.Endpoint) (certrot.Prober, error) {
	switch e.Protocol {
	case inventory.ProtocolFTPS:
		ep, err := ftpsEndpoint(inv, e)
		if err != nil {
			return nil, err
		}
		return loggingProber{ftps.Prober{Endpoint: ep}, inv, e}, nil
	case inventory.ProtocolAS2:
		return as2Prober(inv, e)
	}
	return nil, fmt.Errorf("%s: protocol %s has no certificate prober", e.Name, e.Protocol)
}

// loggingProber records pin failures that happen during rotation verification.
type loggingProber struct {
	certrot.Prober
	inv *inventory.Inventory
	e   inventory.Endpoint
}

func (p loggingProber) VerifyTransfer(ctx context.Context, c tlsx.Cred, tag string) (string, error) {
	s, err := p.Prober.VerifyTransfer(ctx, c, tag)
	logServerCertEvent(p.inv, p.e, err)
	return s, err
}

func logServerCertEvent(inv *inventory.Inventory, e inventory.Endpoint, err error) {
	var sce *tlsx.ServerCertError
	if !errors.As(err, &sce) {
		return
	}
	lg, lerr := openEventLog(inv)
	if lerr != nil {
		return
	}
	defer lg.Close()
	_ = lg.Log(eventlog.Event{
		Host: e.Name, Account: e.Account, Action: sce.ErrorKind(), Result: eventlog.ResultFailed,
		ErrorKind: sce.ErrorKind(), Error: sce.Error(),
		Details: map[string]string{
			"presented_fingerprint": sce.Presented,
			"presented_subject":     sce.Subject,
			"pinned_fingerprints":   strings.Join(sce.Want, ","),
			"addr":                  sce.Addr,
		},
	})
}

// scanCertEndpoint inventories a certificate endpoint: our current certificate (does it still
// work?), the partner's trust list (what else do they trust for our account?) and the server's
// certificate (pinned? expiring?).
func scanCertEndpoint(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint, res scanResult) scanResult {
	fail := func(err error) scanResult {
		res.Error = err.Error()
		res.ErrorKind = sshx.ErrorKind(err)
		return res
	}
	cred, err := certStore(inv, e).Current()
	if err != nil {
		return fail(err)
	}
	res.ClientKeyFP = cred.Fingerprint()

	switch e.Protocol {
	case inventory.ProtocolFTPS:
		c, err := dialFTPS(ctx, inv, e, cred)
		if err != nil {
			return fail(err)
		}
		res.HostKey = tlsx.SPKIFingerprint(&c.ServerCert) + " (TLS SPKI pin)"
		na := c.ServerCert.NotAfter.UTC()
		res.ServerCertNotAfter = &na
		_ = c.Close()
	case inventory.ProtocolAS2:
		if err := as2Check(ctx, inv, e, cred); err != nil {
			return fail(err)
		}
	}

	bundle, err := partnerFor(inv, e).Get(ctx)
	if err != nil {
		return fail(err)
	}
	for _, b := range tlsx.ParseBundle(bundle) {
		sk := scannedKey{Line: b.Index, Credential: "x509"}
		if b.ParseErr != nil {
			sk.ParseError = b.ParseErr.Error()
			res.Keys = append(res.Keys, sk)
			continue
		}
		t, bits := tlsx.KeyType(b.Cert)
		nb, na := b.Cert.NotBefore.UTC(), b.Cert.NotAfter.UTC()
		sk.Fingerprint, sk.Type, sk.Bits = tlsx.Fingerprint(b.Cert), "x509-"+t, bits
		sk.Comment = fmt.Sprintf("CN=%s expires=%s", b.Cert.Subject.CommonName, na.Format(time.DateOnly))
		sk.NotBefore, sk.NotAfter = &nb, &na
		sk.InUse = sk.Fingerprint == res.ClientKeyFP
		res.Keys = append(res.Keys, sk)
	}
	return res
}
