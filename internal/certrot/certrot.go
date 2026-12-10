// Package certrot rotates X.509 client certificates (FTPS mutual TLS; designed to cover AS2
// signing certificates too, which are not implemented yet) with
// the same zero-downtime state machine and audit trail as SSH key rotation:
//
//	PREFLIGHT       current certificate works (baseline transfer); snapshot the partner's trust list
//	GENERATE        new ECDSA P-256 self-signed certificate
//	STAGE           partner trusts old AND new (overlap); re-read the trust list to prove it
//	VERIFY_NEW      real transfer signed/authenticated with the NEW certificate
//	CUTOVER         atomically repoint <endpoint>.current at the new certificate
//	(grace)
//	REVOKE          partner trusts ONLY the new certificate (new first = primary); re-read to prove it
//	VERIFY_REVOKED  OLD certificate must be REJECTED; NEW must still transfer
//
// The partner's trust list is reached through a Partner (get/put of an ordered PEM bundle): a
// vsftpd CA file, a vendor's MFT API, or (planned) an AS2 partnership's primary/fallback certificates.
// keyrot computes every change itself and verifies it by reading the list back, so a partner
// adapter only has to store bytes faithfully.
package certrot

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

// Partner reads and replaces the counterparty's trust list for our account.
type Partner interface {
	// Get returns the trust list as an ordered PEM bundle (first = primary where order matters).
	Get(ctx context.Context) ([]byte, error)
	// Put replaces the trust list. Implementations must make the switch atomic on their side.
	Put(ctx context.Context, bundle []byte) error
}

// Prober tests a certificate with brand-new connections/messages, exactly as a job would.
type Prober interface {
	// VerifyTransfer proves cred can move data end to end; returns a human-readable proof.
	VerifyTransfer(ctx context.Context, cred tlsx.Cred, tag string) (string, error)
	// ExpectRejected returns nil only if the partner positively rejects cred (not a network error).
	ExpectRejected(ctx context.Context, cred tlsx.Cred) error
}

// Store manages our certificates and the <endpoint>.current pointer.
type Store interface {
	Current() (tlsx.Cred, error)
	Generate(now time.Time) (tlsx.Cred, error)
	Point(dir string) (previous string, err error)
	Discard(dir string) error
}

// Config parameterises one rotation.
type Config struct {
	Endpoint   string
	Account    string
	Credential string // "ftps-client-cert", "as2-signing-cert" (audit log detail)
	RunID      string
	DryRun     bool
	Grace      time.Duration
	FailAt     rotate.Step
	BackupDir  string // local copies of the partner trust list before every change
	Now        func() time.Time
}

// Rotator runs the state machine for one certificate.
type Rotator struct {
	Cfg      Config
	Partner  Partner
	Prober   Prober
	Store    Store
	Log      *eventlog.Logger
	Progress io.Writer
}

type state struct {
	old, new   tlsx.Cred
	snap       []byte
	staged     bool
	cutover    bool
	generated  bool
	backupPath string
}

// Run executes the rotation; the Result says what happened (it never panics on remote failure).
func (r *Rotator) Run(ctx context.Context) (res rotate.Result) {
	now := r.Cfg.Now
	if now == nil {
		now = time.Now
	}
	res = rotate.Result{Endpoint: r.Cfg.Endpoint, Account: r.Cfg.Account, RunID: r.Cfg.RunID, Started: now().UTC()}
	st := &state{}
	defer func() { res.Duration = now().Sub(res.Started) }()

	r.event("ROTATE_START", eventlog.ResultInfo, "", "", nil, map[string]string{"dry_run": fmt.Sprint(r.Cfg.DryRun)})

	step := func(s rotate.Step, fn func() (string, error)) error {
		t0 := now()
		r.progressf("  %-15s ", s)
		detail, err := fn()
		if err == nil && s == r.Cfg.FailAt && s != rotate.StepRollback {
			err = fmt.Errorf("%w after %s completed", rotate.ErrDrill, s)
		}
		rec := rotate.StepRecord{Step: s, OK: err == nil, Duration: now().Sub(t0), Detail: detail}
		res.Steps = append(res.Steps, rec)
		result := eventlog.ResultOK
		if err != nil {
			result = eventlog.ResultFailed
			r.progressf("FAIL  %v\n", err)
		} else {
			r.progressf("ok    %s\n", detail)
		}
		r.event("ROTATE_"+string(s), result, fp(st.old), fp(st.new), err,
			map[string]string{"detail": detail, "duration_ms": fmt.Sprint(rec.Duration.Milliseconds())})
		return err
	}
	fail := func(s rotate.Step, err error) rotate.Result {
		res.Status = rotate.StatusFailed
		res.FailedStep = s
		res.Error = err.Error()
		res.ErrorKind = sshx.ErrorKind(err)
		if st.staged || st.cutover || st.generated {
			r.rollback(ctx, st, &res, step)
		}
		r.event("ROTATE_FAILED", eventlog.ResultFailed, fp(st.old), fp(st.new), err,
			map[string]string{"failed_step": string(s), "rolled_back": fmt.Sprint(res.RolledBack),
				"duration_ms": fmt.Sprint(now().Sub(res.Started).Milliseconds())})
		return res
	}

	// ---- PREFLIGHT ------------------------------------------------------------------------
	if err := step(rotate.StepPreflight, func() (string, error) {
		var err error
		if st.old, err = r.Store.Current(); err != nil {
			return "", fmt.Errorf("load current client certificate: %w", err)
		}
		res.OldFingerprint = fp(st.old)
		if st.snap, err = r.Partner.Get(ctx); err != nil {
			return "", fmt.Errorf("read partner trust list: %w", err)
		}
		if !tlsx.BundleContains(st.snap, res.OldFingerprint) {
			return "", fmt.Errorf("current certificate %s is not in the partner's trust list; refusing to rotate "+
				"(it could not be revoked, so access must come from somewhere else)", res.OldFingerprint)
		}
		if _, err := r.Prober.VerifyTransfer(ctx, st.old, r.Cfg.RunID+"-baseline"); err != nil {
			if k := sshx.ErrorKind(err); k == "SERVER_CERT_MISMATCH" || k == "SERVER_CERT_UNKNOWN" {
				return "", fmt.Errorf("server identity check failed, nothing changed: %w", err)
			}
			return "", fmt.Errorf("baseline transfer with the CURRENT certificate fails, so the endpoint is already broken "+
				"(not a certificate problem; nothing changed): %w", err)
		}
		return fmt.Sprintf("current certificate %s works (baseline ok, expires %s); partner trusts %d certificate(s)",
			res.OldFingerprint, st.old.Cert.NotAfter.UTC().Format(time.DateOnly), len(tlsx.BundleCerts(st.snap))), nil
	}); err != nil {
		return fail(rotate.StepPreflight, err)
	}

	if r.Cfg.DryRun {
		res.Status = rotate.StatusPlanned
		res.Plan = []string{
			fmt.Sprintf("GENERATE        new ECDSA P-256 self-signed certificate for %s", r.Cfg.Endpoint),
			"STAGE           back up the partner trust list, then add the new certificate (old + new trusted)",
			"VERIFY_NEW      real transfer using the NEW certificate",
			fmt.Sprintf("CUTOVER         repoint %s.current at the new certificate", r.Cfg.Endpoint),
			fmt.Sprintf("REVOKE          partner trusts only the new certificate; old %s removed (after %s grace)", res.OldFingerprint, r.Cfg.Grace),
			"VERIFY_REVOKED  OLD certificate must be rejected; NEW must still transfer",
		}
		r.event("ROTATE_PLANNED", eventlog.ResultSkipped, res.OldFingerprint, "", nil, nil)
		return res
	}

	// ---- GENERATE -------------------------------------------------------------------------
	if err := step(rotate.StepGenerate, func() (string, error) {
		var err error
		if st.new, err = r.Store.Generate(now()); err != nil {
			return "", err
		}
		st.generated = true
		res.NewFingerprint, res.NewKeyPath = fp(st.new), st.new.Dir
		return fmt.Sprintf("%s %s", tlsx.Label(st.new.Cert), res.NewFingerprint), nil
	}); err != nil {
		return fail(rotate.StepGenerate, err)
	}

	// ---- STAGE ----------------------------------------------------------------------------
	if err := step(rotate.StepStage, func() (string, error) {
		path, err := r.backup(st.snap)
		if err != nil {
			return "", fmt.Errorf("back up partner trust list: %w", err)
		}
		st.backupPath, res.BackupRef = path, sshx.DisplayPath(path)
		st.staged = true
		staged := withoutFP(tlsx.BundleCerts(st.snap), res.NewFingerprint)
		staged = append(staged, st.new.Cert) // appended = fallback for partners that care about order
		if err := r.put(ctx, staged, []string{res.OldFingerprint, res.NewFingerprint}, nil); err != nil {
			return "", err
		}
		return "partner trusts old + new (overlap); backup " + res.BackupRef, nil
	}); err != nil {
		return fail(rotate.StepStage, err)
	}

	// ---- VERIFY_NEW -----------------------------------------------------------------------
	if err := step(rotate.StepVerifyNew, func() (string, error) {
		proof, err := r.Prober.VerifyTransfer(ctx, st.new, r.Cfg.RunID)
		if err != nil {
			return "", fmt.Errorf("new certificate transfer check: %w", err)
		}
		return proof, nil
	}); err != nil {
		return fail(rotate.StepVerifyNew, err)
	}

	// ---- CUTOVER --------------------------------------------------------------------------
	if err := step(rotate.StepCutover, func() (string, error) {
		if _, err := r.Store.Point(st.new.Dir); err != nil {
			return "", err
		}
		st.cutover = true
		return "jobs now use the new certificate", nil
	}); err != nil {
		return fail(rotate.StepCutover, err)
	}

	if r.Cfg.Grace > 0 {
		r.progressf("  %-15s %s\n", "(grace)", r.Cfg.Grace)
		select {
		case <-time.After(r.Cfg.Grace):
		case <-ctx.Done():
			return fail(rotate.StepRevoke, ctx.Err())
		}
	}

	// ---- REVOKE ---------------------------------------------------------------------------
	if err := step(rotate.StepRevoke, func() (string, error) {
		rest := withoutFP(withoutFP(tlsx.BundleCerts(st.snap), res.OldFingerprint), res.NewFingerprint)
		final := append([]*x509.Certificate{st.new.Cert}, rest...) // new first = primary
		if err := r.put(ctx, final, []string{res.NewFingerprint}, []string{res.OldFingerprint}); err != nil {
			return "", err
		}
		return "old certificate removed from the partner trust list", nil
	}); err != nil {
		return fail(rotate.StepRevoke, err)
	}

	// ---- VERIFY_REVOKED -------------------------------------------------------------------
	if err := step(rotate.StepVerifyRevoked, func() (string, error) {
		if err := r.Prober.ExpectRejected(ctx, st.old); err != nil {
			return "", fmt.Errorf("old certificate: %w", err)
		}
		proof, err := r.Prober.VerifyTransfer(ctx, st.new, r.Cfg.RunID)
		if err != nil {
			return "", fmt.Errorf("new certificate after revoke: %w", err)
		}
		return "old certificate rejected; new: " + proof, nil
	}); err != nil {
		return fail(rotate.StepVerifyRevoked, err)
	}

	res.Status = rotate.StatusSuccess
	r.event("ROTATE_COMPLETE", eventlog.ResultOK, res.OldFingerprint, res.NewFingerprint, nil,
		map[string]string{"duration_ms": fmt.Sprint(now().Sub(res.Started).Milliseconds())})
	return res
}

// put writes certs and then reads the list back: the change only counts once the partner
// demonstrably holds every fingerprint in must and none in mustNot.
func (r *Rotator) put(ctx context.Context, certs []*x509.Certificate, must, mustNot []string) error {
	if len(certs) == 0 {
		return tlsx.ErrEmptyTrust
	}
	if err := r.Partner.Put(ctx, tlsx.EncodeBundle(certs)); err != nil {
		return fmt.Errorf("update partner trust list: %w", err)
	}
	got, err := r.Partner.Get(ctx)
	if err != nil {
		return fmt.Errorf("read back partner trust list: %w", err)
	}
	for _, f := range must {
		if !tlsx.BundleContains(got, f) {
			return fmt.Errorf("partner trust list does not contain %s after update", f)
		}
	}
	for _, f := range mustNot {
		if tlsx.BundleContains(got, f) {
			return fmt.Errorf("partner trust list still contains %s after update", f)
		}
	}
	return nil
}

func (r *Rotator) backup(snap []byte) (string, error) {
	dir := r.Cfg.BackupDir
	if dir == "" {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-trust-%s.pem", r.Cfg.Endpoint, r.Cfg.RunID))
	return path, os.WriteFile(path, snap, 0o600)
}

// rollback restores the partner's trust list byte for byte, repoints the client, discards the
// new certificate and proves the old one works again.
func (r *Rotator) rollback(ctx context.Context, st *state, res *rotate.Result, step func(rotate.Step, func() (string, error)) error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	err := step(rotate.StepRollback, func() (string, error) {
		var errs []error
		var done []string
		// Clients already use the NEW certificate: bridge first (snapshot + new), move clients
		// back, then restore the exact snapshot - never a moment where the certificate jobs load
		// is untrusted.
		bridged := false
		if st.staged && st.cutover {
			bridge := append(tlsx.BundleCerts(st.snap), st.new.Cert)
			if err := r.put(rctx, withoutDup(bridge), []string{fp(st.old), fp(st.new)}, nil); err != nil {
				errs = append(errs, fmt.Errorf("re-trust old certificate for rollback: %w (manual restore from %s)", err, res.BackupRef))
			} else {
				bridged = true
				done = append(done, "old certificate trusted again alongside the new one")
			}
		}
		if st.cutover && len(errs) == 0 {
			if _, err := r.Store.Point(st.old.Dir); err != nil {
				errs = append(errs, fmt.Errorf("repoint client certificate: %w", err))
			} else {
				done = append(done, "client certificate pointer restored")
			}
		}
		if st.cutover && !bridged && len(errs) > 0 {
			done = append(done, "clients left on the new certificate (still trusted)")
		}
		if bridged && len(errs) == 0 {
			// A job that loaded the NEW certificate just before the repoint may connect after
			// the restore removes it: give it the same grace as before REVOKE.
			if d := rotate.GraceWait(rctx, r.Cfg.Grace); d != "" {
				done = append(done, d)
			}
		}
		if st.staged && len(errs) == 0 {
			err := r.Partner.Put(rctx, st.snap)
			if err == nil {
				var got []byte
				if got, err = r.Partner.Get(rctx); err == nil && !bytes.Equal(normalize(got), normalize(st.snap)) {
					err = errors.New("trust list read back differs from the snapshot")
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("restore partner trust list: %w (manual restore from %s)", err, res.BackupRef))
			} else {
				done = append(done, "partner trust list restored")
			}
		}
		if st.generated && len(errs) == 0 {
			if err := r.Store.Discard(st.new.Dir); err != nil {
				errs = append(errs, fmt.Errorf("discard new certificate: %w", err))
			} else {
				done = append(done, "new certificate discarded")
			}
		}
		if len(errs) == 0 && st.staged {
			if proof, err := r.Prober.VerifyTransfer(rctx, st.old, r.Cfg.RunID+"-rollback"); err != nil {
				errs = append(errs, fmt.Errorf("old certificate does not work after rollback: %w", err))
			} else {
				done = append(done, "old certificate verified ("+proof+")")
			}
		}
		return joinDetail(done), errors.Join(errs...)
	})
	res.RolledBack = err == nil
	if err != nil {
		res.RollbackError = err.Error()
	}
}

func (r *Rotator) event(action, result, oldFP, newFP string, err error, details map[string]string) {
	if details == nil {
		details = map[string]string{}
	}
	if r.Cfg.Credential != "" {
		details["credential"] = r.Cfg.Credential
	}
	e := eventlog.Event{RunID: r.Cfg.RunID, Host: r.Cfg.Endpoint, Account: r.Cfg.Account, Action: action,
		OldFingerprint: oldFP, NewFingerprint: newFP, Result: result, Details: details}
	if err != nil {
		e.Error = err.Error()
		e.ErrorKind = sshx.ErrorKind(err)
	}
	if d, ok := details["duration_ms"]; ok {
		_, _ = fmt.Sscan(d, &e.DurationMS)
		delete(details, "duration_ms")
	}
	if details["detail"] == "" {
		delete(details, "detail")
	}
	if len(details) == 0 {
		e.Details = nil
	}
	_ = r.Log.Log(e)
}

func (r *Rotator) progressf(format string, a ...any) {
	if r.Progress != nil {
		fmt.Fprintf(r.Progress, format, a...)
	}
}

func fp(c tlsx.Cred) string {
	if c.Cert == nil {
		return ""
	}
	return c.Fingerprint()
}

func withoutFP(certs []*x509.Certificate, f string) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if tlsx.Fingerprint(c) != f {
			out = append(out, c)
		}
	}
	return out
}

// withoutDup drops repeated certificates, keeping the first occurrence.
func withoutDup(certs []*x509.Certificate) []*x509.Certificate {
	seen := map[string]bool{}
	var out []*x509.Certificate
	for _, c := range certs {
		if f := tlsx.Fingerprint(c); !seen[f] {
			seen[f] = true
			out = append(out, c)
		}
	}
	return out
}

// normalize compares trust lists by certificate content, ignoring PEM whitespace differences.
func normalize(b []byte) []byte { return tlsx.EncodeBundle(tlsx.BundleCerts(b)) }

func joinDetail(parts []string) string {
	var buf bytes.Buffer
	for i, p := range parts {
		if i > 0 {
			buf.WriteString("; ")
		}
		buf.WriteString(p)
	}
	return buf.String()
}
