package certrot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// fakePartner is a trust list in memory; fakeProber accepts exactly the certificates in it,
// which is how vsftpd's CA file and an AS2 partnership behave.
type fakePartner struct {
	onPut   func()
	mu      sync.Mutex
	bundle  []byte
	puts    int
	failPut int // fail the n-th Put (1-based); 0 = never
	ignore  bool
}

func (p *fakePartner) Get(context.Context) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.bundle...), nil
}

func (p *fakePartner) Put(_ context.Context, b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.puts++
	if p.puts == p.failPut {
		return errors.New("partner API unavailable")
	}
	if !p.ignore {
		p.bundle = append([]byte(nil), b...)
	}
	if p.onPut != nil {
		p.mu.Unlock()
		p.onPut()
		p.mu.Lock()
	}
	return nil
}

type fakeProber struct{ p *fakePartner }

func (f fakeProber) VerifyTransfer(ctx context.Context, c tlsx.Cred, _ string) (string, error) {
	b, _ := f.p.Get(ctx)
	if !tlsx.BundleContains(b, c.Fingerprint()) {
		return "", fmt.Errorf("%w: certificate not trusted", sshx.ErrAuthFailed)
	}
	return "4096 bytes", nil
}

func (f fakeProber) ExpectRejected(ctx context.Context, c tlsx.Cred) error {
	if _, err := f.VerifyTransfer(ctx, c, ""); err == nil {
		return errors.New("still accepted")
	}
	return nil
}

type fixture struct {
	dir     string
	store   FileStore
	partner *fakePartner
	old     tlsx.Cred
	other   tlsx.Cred // a second, unrelated trusted certificate (must survive every change)
	log     *eventlog.Logger
	logPath string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{dir: dir, store: FileStore{KeysDir: dir, Endpoint: "vendor-d", CommonName: "svc_edt", Org: "test", Validity: 365 * 24 * time.Hour}}
	var err error
	if f.old, err = f.store.Generate(time.Now().Add(-300 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Point(f.old.Dir); err != nil {
		t.Fatal(err)
	}
	cert, key, err := tlsx.NewSelfSigned("vendor-monitoring", "vendor", time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.other = tlsx.Cred{Cert: cert, Key: key}
	f.partner = &fakePartner{bundle: append(tlsx.CertPEM(f.old.Cert), tlsx.CertPEM(f.other.Cert)...)}
	f.logPath = filepath.Join(dir, "audit.jsonl")
	if f.log, err = eventlog.Open(f.logPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.log.Close() })
	return f
}

func (f *fixture) rotator(failAt rotate.Step) *Rotator {
	return &Rotator{
		Cfg:     Config{Endpoint: "vendor-d", Account: "svc_edt", Credential: "ftps-client-cert", RunID: "r1", FailAt: failAt, BackupDir: filepath.Join(f.dir, "backups")},
		Partner: f.partner, Prober: fakeProber{f.partner}, Store: f.store, Log: f.log,
	}
}

func (f *fixture) current(t *testing.T) tlsx.Cred {
	t.Helper()
	c, err := f.store.Current()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRotateSuccess(t *testing.T) {
	f := newFixture(t)
	res := f.rotator("").Run(context.Background())
	if res.Status != rotate.StatusSuccess {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	cur := f.current(t)
	if cur.Fingerprint() == f.old.Fingerprint() || cur.Fingerprint() != res.NewFingerprint {
		t.Fatalf("pointer not moved to the new certificate")
	}
	certs := tlsx.BundleCerts(f.partner.bundle)
	if len(certs) != 2 || tlsx.Fingerprint(certs[0]) != res.NewFingerprint || tlsx.Fingerprint(certs[1]) != f.other.Fingerprint() {
		t.Fatalf("final trust list should be [new (primary), other]; got %d certs", len(certs))
	}
	if tlsx.BundleContains(f.partner.bundle, f.old.Fingerprint()) {
		t.Fatal("old certificate still trusted")
	}
	if !cur.Cert.NotAfter.After(time.Now().Add(364 * 24 * time.Hour)) {
		t.Fatalf("new certificate validity too short: %s", cur.Cert.NotAfter)
	}
	var steps []string
	for _, s := range res.Steps {
		steps = append(steps, string(s.Step))
	}
	if got := strings.Join(steps, ","); got != "PREFLIGHT,GENERATE,STAGE,VERIFY_NEW,CUTOVER,REVOKE,VERIFY_REVOKED" {
		t.Fatalf("steps: %s", got)
	}
}

func TestStageKeepsOldTrustedAndOrdersNewAsFallback(t *testing.T) {
	f := newFixture(t)
	res := f.rotator(rotate.StepVerifyNew).Run(context.Background()) // stop right after the overlap was proven
	if res.Status != rotate.StatusFailed || !res.RolledBack {
		t.Fatalf("drill should fail and roll back: %+v", res)
	}
	// During the run, STAGE wrote [old, other, new]; the backup holds the original list.
	b, err := os.ReadFile(filepath.Join(f.dir, "backups", "vendor-d-trust-r1.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(tlsx.EncodeBundle(tlsx.BundleCerts(b))) != string(tlsx.EncodeBundle(tlsx.BundleCerts(f.partner.bundle))) {
		t.Fatal("rollback did not restore the trust list to the backup")
	}
}

func TestRollbackAfterRevokeRestoresEverything(t *testing.T) {
	f := newFixture(t)
	before := append([]byte(nil), f.partner.bundle...)
	res := f.rotator(rotate.StepVerifyRevoked).Run(context.Background())
	if res.Status != rotate.StatusFailed || !res.RolledBack || res.FailedStep != rotate.StepVerifyRevoked {
		t.Fatalf("want rolled-back failure at VERIFY_REVOKED, got %+v", res)
	}
	if string(f.partner.bundle) != string(before) {
		t.Fatal("trust list not restored byte for byte")
	}
	if f.current(t).Fingerprint() != f.old.Fingerprint() {
		t.Fatal("client pointer not restored")
	}
	if _, err := os.Stat(res.NewKeyPath); !os.IsNotExist(err) {
		t.Fatal("new certificate not discarded")
	}
}

func TestPreflightRefusesWhenCurrentCertNotTrusted(t *testing.T) {
	f := newFixture(t)
	f.partner.bundle = tlsx.CertPEM(f.other.Cert)
	res := f.rotator("").Run(context.Background())
	if res.Status != rotate.StatusFailed || res.FailedStep != rotate.StepPreflight || res.RolledBack {
		t.Fatalf("want preflight failure without changes, got %+v", res)
	}
	if f.partner.puts != 0 {
		t.Fatal("partner was modified")
	}
}

func TestPartnerThatIgnoresUpdatesIsCaught(t *testing.T) {
	f := newFixture(t)
	f.partner.ignore = true // e.g. a hook that exits 0 without doing anything
	res := f.rotator("").Run(context.Background())
	if res.Status != rotate.StatusFailed || res.FailedStep != rotate.StepStage {
		t.Fatalf("want STAGE failure from read-back verification, got %+v", res)
	}
	if !strings.Contains(res.Error, "does not contain") {
		t.Fatalf("error should explain the read-back mismatch: %s", res.Error)
	}
}

func TestStagePutFailureRollsBack(t *testing.T) {
	f := newFixture(t)
	f.partner.failPut = 1
	res := f.rotator("").Run(context.Background())
	if res.Status != rotate.StatusFailed || res.FailedStep != rotate.StepStage || !res.RolledBack {
		t.Fatalf("got %+v", res)
	}
	if f.current(t).Fingerprint() != f.old.Fingerprint() {
		t.Fatal("pointer moved")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	f := newFixture(t)
	r := f.rotator("")
	r.Cfg.DryRun = true
	res := r.Run(context.Background())
	if res.Status != rotate.StatusPlanned || len(res.Plan) == 0 {
		t.Fatalf("got %+v", res)
	}
	if f.partner.puts != 0 {
		t.Fatal("dry run modified the partner")
	}
	entries, _ := os.ReadDir(filepath.Join(f.dir, "vendor-d"))
	if len(entries) != 1 {
		t.Fatalf("dry run generated a certificate (%d dirs)", len(entries))
	}
}

func TestEveryStepIsAuditLogged(t *testing.T) {
	f := newFixture(t)
	f.rotator("").Run(context.Background())
	events, _, err := eventlog.ReadAll(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range events {
		actions = append(actions, e.Action)
		if e.Details["credential"] != "ftps-client-cert" {
			t.Fatalf("%s: missing credential detail", e.Action)
		}
	}
	want := "ROTATE_START,ROTATE_PREFLIGHT,ROTATE_GENERATE,ROTATE_STAGE,ROTATE_VERIFY_NEW,ROTATE_CUTOVER,ROTATE_REVOKE,ROTATE_VERIFY_REVOKED,ROTATE_COMPLETE"
	if got := strings.Join(actions, ","); got != want {
		t.Fatalf("actions:\n got %s\nwant %s", got, want)
	}
}

func TestCommandPartnerRefusesEmptyTrust(t *testing.T) {
	p := CommandPartner{Argv: []string{"true"}}
	if err := p.Put(context.Background(), nil); !errors.Is(err, tlsx.ErrEmptyTrust) {
		t.Fatalf("want ErrEmptyTrust, got %v", err)
	}
}

func TestCommandPartnerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "trust.pem")
	script := filepath.Join(dir, "partner.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
case $1 in
  get) cat "`+store+`" ;;
  put) cp "$2" "`+store+`" ;;
  *) echo "bad op" >&2; exit 2 ;;
esac
`), 0o755)
	cert, _, _ := tlsx.NewSelfSigned("x", "y", time.Now(), time.Hour)
	p := CommandPartner{Argv: []string{script}}
	if err := p.Put(context.Background(), tlsx.CertPEM(cert)); err != nil {
		t.Fatal(err)
	}
	got, err := p.Get(context.Background())
	if err != nil || !tlsx.BundleContains(got, tlsx.Fingerprint(cert)) {
		t.Fatalf("round trip failed: %v", err)
	}
	bad := CommandPartner{Argv: []string{script, "nope"}}
	if _, err := bad.Get(context.Background()); err == nil || !strings.Contains(err.Error(), "bad op") {
		t.Fatalf("hook stderr should surface in the error, got %v", err)
	}
}

// pointerStore wraps FileStore to observe repoints.
type pointerStore struct {
	FileStore
	onPoint func()
}

func (s pointerStore) Point(dir string) (string, error) {
	prev, err := s.FileStore.Point(dir)
	if s.onPoint != nil {
		s.onPoint()
	}
	return prev, err
}

// Zero-downtime invariant through rotation and every rollback: the certificate jobs load from
// <endpoint>.current is always in the partner's trust list.
func TestNoTrustGapDuringRotationOrRollback(t *testing.T) {
	for _, failAt := range []rotate.Step{"", rotate.StepStage, rotate.StepVerifyNew, rotate.StepCutover, rotate.StepRevoke, rotate.StepVerifyRevoked} {
		t.Run("fail-at-"+string(failAt), func(t *testing.T) {
			f := newFixture(t)
			var gaps []string
			check := func(what string) func() {
				return func() {
					cur, err := f.store.Current()
					if err == nil && !tlsx.BundleContains(f.partner.bundle, cur.Fingerprint()) {
						gaps = append(gaps, what+": current certificate not trusted")
					}
				}
			}
			f.partner.onPut = check("trust change")
			r := f.rotator(failAt)
			r.Store = pointerStore{FileStore: f.store, onPoint: check("client repoint")}
			res := r.Run(context.Background())
			if failAt != "" && !res.RolledBack {
				t.Fatalf("expected a rolled-back failure: %+v", res)
			}
			if len(gaps) > 0 {
				t.Fatalf("transfers would fail during the run:\n%s", strings.Join(gaps, "\n"))
			}
		})
	}
}
