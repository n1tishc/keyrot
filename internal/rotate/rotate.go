// Package rotate implements zero-downtime SSH client key rotation for one endpoint.
//
// State machine (every step is written to the JSONL audit log):
//
//	PREFLIGHT       open a control session with the OLD key; check permissions; snapshot authorized_keys
//	GENERATE        new ed25519 keypair, comment "keyrot created=<date> host=<endpoint>"
//	STAGE           append the new public key  -> old AND new keys both work (overlap period)
//	VERIFY_NEW      fresh connection with the NEW key: upload, download, SHA-256 compare, delete
//	CUTOVER         atomically repoint <endpoint>.current at the new key
//	(grace)         let in-flight jobs that already loaded the old key finish connecting
//	REVOKE          remove the OLD public key
//	VERIFY_REVOKED  fresh connection with the OLD key must be REJECTED; NEW key must still transfer
//
// Any failure from STAGE onwards triggers ROLLBACK: restore the authorized_keys snapshot (through
// the control session, which stays authenticated even after its key is revoked), repoint the
// client at the old key, discard the new key, and prove the old key transfers again. If clients
// had already cut over, rollback keeps an overlap of its own: old key re-authorized alongside the
// new one, clients moved back, and only then the exact snapshot.
package rotate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// Step names one stage of the rotation.
type Step string

const (
	StepPreflight     Step = "PREFLIGHT"
	StepGenerate      Step = "GENERATE"
	StepStage         Step = "STAGE"
	StepVerifyNew     Step = "VERIFY_NEW"
	StepCutover       Step = "CUTOVER"
	StepRevoke        Step = "REVOKE"
	StepVerifyRevoked Step = "VERIFY_REVOKED"
	StepRollback      Step = "ROLLBACK"
)

// Status is the outcome of a rotation.
type Status string

const (
	StatusSuccess Status = "success"
	StatusFailed  Status = "failed"
	StatusSkipped Status = "skipped"
	StatusPlanned Status = "planned" // --dry-run
)

// Snapshot is a restorable copy of the server-side key store.
type Snapshot struct {
	Content   []byte
	Mode      uint32
	BackupRef string // where the backup copy was saved (for operators)
}

// Server is the server-side key store of one endpoint, reached through a control session.
type Server interface {
	// Preflight checks conditions that would make key auth fail after we edit (e.g. StrictModes).
	Preflight(ctx context.Context) error
	// Snapshot captures the current key store (read-only).
	Snapshot(ctx context.Context) (Snapshot, error)
	// Backup persists a copy of the snapshot (server side and locally) and says where.
	Backup(ctx context.Context, s Snapshot) (string, error)
	// Add authorizes pub. Remove de-authorizes every entry with fingerprint.
	Add(ctx context.Context, pub ssh.PublicKey, comment string) error
	Remove(ctx context.Context, fingerprint string) error
	// Restore puts the key store back exactly as captured.
	Restore(ctx context.Context, s Snapshot) error
	Close() error
}

// Prober tests keys with brand-new connections, exactly as a transfer job would.
type Prober interface {
	VerifyTransfer(ctx context.Context, signer ssh.Signer, tag string) (sshx.TransferProof, error)
	// VerifyAuth succeeds if signer authenticates (no transfer).
	VerifyAuth(ctx context.Context, signer ssh.Signer) error
	// ExpectRejected returns nil only if the server positively rejects signer at authentication.
	ExpectRejected(ctx context.Context, signer ssh.Signer) error
}

// ErrDrill is the injected failure used by --drill-fail-at rollback drills.
var ErrDrill = errors.New("injected failure (rollback drill)")

// ClientKeys manages the client-side private keys and the "current key" pointer.
type ClientKeys interface {
	Current() (ssh.Signer, string, error)
	Generate(comment string) (ssh.Signer, string, error)
	// Point atomically makes path the current key and returns the previous target.
	Point(path string) (previous string, err error)
	Discard(path string) error
}

// OpenServerFunc opens a control session to the endpoint authenticated with signer.
type OpenServerFunc func(ctx context.Context, signer ssh.Signer) (Server, error)

// Config parameterises one rotation.
type Config struct {
	Endpoint string
	Account  string
	RunID    string
	DryRun   bool
	// Grace is the pause between CUTOVER and REVOKE so that jobs which loaded the old key just
	// before cutover can still authenticate.
	Grace time.Duration
	// FailAt injects a failure right AFTER this step has really executed (rollback drills/tests).
	FailAt Step
	Now    func() time.Time
}

// Rotator runs the state machine for one endpoint.
type Rotator struct {
	Cfg        Config
	OpenServer OpenServerFunc
	Prober     Prober
	Keys       ClientKeys
	Log        *eventlog.Logger
	Progress   io.Writer // human-readable step output; may be nil
}

// StepRecord is the outcome of one step.
type StepRecord struct {
	Step     Step          `json:"step"`
	OK       bool          `json:"ok"`
	Duration time.Duration `json:"duration_ns"`
	Detail   string        `json:"detail,omitempty"`
}

// Result is the outcome of a rotation.
type Result struct {
	Endpoint       string        `json:"endpoint"`
	Account        string        `json:"account"`
	RunID          string        `json:"run_id"`
	Status         Status        `json:"status"`
	FailedStep     Step          `json:"failed_step,omitempty"`
	Error          string        `json:"error,omitempty"`
	ErrorKind      string        `json:"error_kind,omitempty"`
	SkipReason     string        `json:"skip_reason,omitempty"`
	RolledBack     bool          `json:"rolled_back"`
	RollbackError  string        `json:"rollback_error,omitempty"`
	OldFingerprint string        `json:"old_fingerprint,omitempty"`
	NewFingerprint string        `json:"new_fingerprint,omitempty"`
	NewKeyPath     string        `json:"new_key_path,omitempty"`
	BackupRef      string        `json:"backup,omitempty"`
	Started        time.Time     `json:"started"`
	Duration       time.Duration `json:"duration_ns"`
	Steps          []StepRecord  `json:"steps"`
	Plan           []string      `json:"plan,omitempty"`
}

// progress of a run, used to decide what rollback must undo.
type state struct {
	oldSigner  ssh.Signer
	oldPath    string
	newSigner  ssh.Signer
	newPath    string
	server     Server
	snap       Snapshot
	staged     bool
	cutover    bool
	prevTarget string
}

// Run executes the rotation. It never panics on remote failure; the Result says what happened.
func (r *Rotator) Run(ctx context.Context) (res Result) {
	now := r.Cfg.Now
	if now == nil {
		now = time.Now
	}
	res = Result{Endpoint: r.Cfg.Endpoint, Account: r.Cfg.Account, RunID: r.Cfg.RunID, Started: now().UTC()}
	st := &state{}
	defer func() {
		if st.server != nil {
			_ = st.server.Close()
		}
		res.Duration = now().Sub(res.Started)
	}()

	r.event("ROTATE_START", eventlog.ResultInfo, "", "", nil, map[string]string{"dry_run": fmt.Sprint(r.Cfg.DryRun)})

	// step runs fn, records timing, and logs the outcome.
	step := func(s Step, fn func() (string, error)) error {
		t0 := now()
		r.progressf("  %-15s ", s)
		detail, err := fn()
		if err == nil && s == r.Cfg.FailAt && s != StepRollback {
			err = fmt.Errorf("%w after %s completed", ErrDrill, s)
		}
		rec := StepRecord{Step: s, OK: err == nil, Duration: now().Sub(t0), Detail: detail}
		res.Steps = append(res.Steps, rec)
		result := eventlog.ResultOK
		if err != nil {
			result = eventlog.ResultFailed
			r.progressf("FAIL  %v\n", err)
		} else {
			r.progressf("ok    %s\n", detail)
		}
		r.event("ROTATE_"+string(s), result, fpOf(st.oldSigner), fpOf(st.newSigner), err,
			map[string]string{"detail": detail, "duration_ms": fmt.Sprint(rec.Duration.Milliseconds())})
		return err
	}
	fail := func(s Step, err error) Result {
		res.Status = StatusFailed
		res.FailedStep = s
		res.Error = err.Error()
		res.ErrorKind = sshx.ErrorKind(err)
		if st.staged || st.cutover || st.newPath != "" {
			r.rollback(ctx, st, &res, step)
		}
		r.event("ROTATE_FAILED", eventlog.ResultFailed, fpOf(st.oldSigner), fpOf(st.newSigner), err,
			map[string]string{"failed_step": string(s), "rolled_back": fmt.Sprint(res.RolledBack),
				"duration_ms": fmt.Sprint(now().Sub(res.Started).Milliseconds())})
		return res
	}

	// ---- PREFLIGHT ------------------------------------------------------------------------
	if err := step(StepPreflight, func() (string, error) {
		var err error
		st.oldSigner, st.oldPath, err = r.Keys.Current()
		if err != nil {
			return "", fmt.Errorf("load current client key: %w", err)
		}
		res.OldFingerprint = fpOf(st.oldSigner)
		st.server, err = r.OpenServer(ctx, st.oldSigner)
		if err != nil {
			return "", err
		}
		if err := st.server.Preflight(ctx); err != nil {
			return "", err
		}
		st.snap, err = st.server.Snapshot(ctx)
		if err != nil {
			return "", fmt.Errorf("snapshot authorized_keys: %w", err)
		}
		if !sshx.ContainsKey(st.snap.Content, res.OldFingerprint) {
			return "", fmt.Errorf("current key %s is not in authorized_keys; refusing to rotate "+
				"(it could not be revoked, so access must come from somewhere else)", res.OldFingerprint)
		}
		// Baseline: transfers must work BEFORE we touch anything. If they don't, rotation can't
		// fix it and can't be verified - and a later failure would be misattributed to the rotation.
		if _, err := r.Prober.VerifyTransfer(ctx, st.oldSigner, r.Cfg.RunID+"-baseline"); err != nil {
			return "", fmt.Errorf("baseline transfer with the CURRENT key fails, so the endpoint is already broken "+
				"(not a key problem; nothing changed): %w", err)
		}
		return fmt.Sprintf("current key %s works (baseline transfer ok); %d bytes of authorized_keys snapshotted",
			res.OldFingerprint, len(st.snap.Content)), nil
	}); err != nil {
		return fail(StepPreflight, err)
	}

	if r.Cfg.DryRun {
		res.Status = StatusPlanned
		res.Plan = []string{
			fmt.Sprintf("GENERATE        new ed25519 key for %s (comment: keyrot created=%s host=%s)", r.Cfg.Endpoint, now().UTC().Format(time.DateOnly), r.Cfg.Endpoint),
			fmt.Sprintf("STAGE           back up, then append new public key to %s:~/%s", r.Cfg.Endpoint, sshx.AuthorizedKeysPath),
			"VERIFY_NEW      SFTP upload/download/SHA-256 round trip using the NEW key",
			fmt.Sprintf("CUTOVER         repoint %s.current at the new key", r.Cfg.Endpoint),
			fmt.Sprintf("REVOKE          remove old key %s (after %s grace)", res.OldFingerprint, r.Cfg.Grace),
			"VERIFY_REVOKED  OLD key must be rejected; NEW key must still transfer",
		}
		r.event("ROTATE_PLANNED", eventlog.ResultSkipped, res.OldFingerprint, "", nil, nil)
		return res
	}

	// ---- GENERATE -------------------------------------------------------------------------
	comment := fmt.Sprintf("keyrot created=%s host=%s", now().UTC().Format(time.DateOnly), r.Cfg.Endpoint)
	if err := step(StepGenerate, func() (string, error) {
		var err error
		st.newSigner, st.newPath, err = r.Keys.Generate(comment)
		if err != nil {
			return "", err
		}
		res.NewFingerprint, res.NewKeyPath = fpOf(st.newSigner), st.newPath
		return fmt.Sprintf("%s %s", st.newSigner.PublicKey().Type(), res.NewFingerprint), nil
	}); err != nil {
		return fail(StepGenerate, err)
	}

	// ---- STAGE ----------------------------------------------------------------------------
	if err := step(StepStage, func() (string, error) {
		ref, err := st.server.Backup(ctx, st.snap)
		if err != nil {
			return "", fmt.Errorf("backup authorized_keys: %w", err)
		}
		st.snap.BackupRef, res.BackupRef = ref, ref
		st.staged = true // assume modified from here on, so rollback restores even on partial failure
		if err := st.server.Add(ctx, st.newSigner.PublicKey(), comment); err != nil {
			return "", err
		}
		return "old + new keys both authorized (overlap); backup " + ref, nil
	}); err != nil {
		return fail(StepStage, err)
	}

	// ---- VERIFY_NEW -----------------------------------------------------------------------
	if err := step(StepVerifyNew, func() (string, error) {
		p, err := r.Prober.VerifyTransfer(ctx, st.newSigner, r.Cfg.RunID)
		if err != nil {
			return "", fmt.Errorf("new key transfer check: %w", err)
		}
		return fmt.Sprintf("%d bytes round-tripped, sha256 %s…", p.Bytes, p.SHA256[:12]), nil
	}); err != nil {
		return fail(StepVerifyNew, err)
	}

	// ---- CUTOVER --------------------------------------------------------------------------
	if err := step(StepCutover, func() (string, error) {
		prev, err := r.Keys.Point(st.newPath)
		if err != nil {
			return "", err
		}
		st.cutover, st.prevTarget = true, prev
		return "client now uses the new key", nil
	}); err != nil {
		return fail(StepCutover, err)
	}

	if r.Cfg.Grace > 0 {
		r.progressf("  %-15s %s\n", "(grace)", r.Cfg.Grace)
		select {
		case <-time.After(r.Cfg.Grace):
		case <-ctx.Done():
			return fail(StepRevoke, ctx.Err())
		}
	}

	// ---- REVOKE ---------------------------------------------------------------------------
	if err := step(StepRevoke, func() (string, error) {
		if err := st.server.Remove(ctx, res.OldFingerprint); err != nil {
			return "", err
		}
		return "old key removed", nil
	}); err != nil {
		return fail(StepRevoke, err)
	}

	// ---- VERIFY_REVOKED -------------------------------------------------------------------
	if err := step(StepVerifyRevoked, func() (string, error) {
		if err := r.Prober.ExpectRejected(ctx, st.oldSigner); err != nil {
			return "", fmt.Errorf("old key: %w", err)
		}
		p, err := r.Prober.VerifyTransfer(ctx, st.newSigner, r.Cfg.RunID)
		if err != nil {
			return "", fmt.Errorf("new key after revoke: %w", err)
		}
		return fmt.Sprintf("old key rejected; new key transferred %d bytes", p.Bytes), nil
	}); err != nil {
		return fail(StepVerifyRevoked, err)
	}

	res.Status = StatusSuccess
	r.event("ROTATE_COMPLETE", eventlog.ResultOK, res.OldFingerprint, res.NewFingerprint, nil,
		map[string]string{"duration_ms": fmt.Sprint(now().Sub(res.Started).Milliseconds())})
	return res
}

// rollback undoes whatever the run got through, then proves the old key works again.
func (r *Rotator) rollback(ctx context.Context, st *state, res *Result, step func(Step, func() (string, error)) error) {
	// Use a fresh context: the original may be the reason we failed (cancelled/timeout).
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()

	err := step(StepRollback, func() (string, error) {
		var errs []error
		var done []string
		// Clients already use the NEW key: removing it first (exact snapshot) and repointing second
		// would fail every job that connects in between - for seconds, with a slow control channel
		// such as SSM. So bridge: snapshot + new key, move clients back, then the exact snapshot.
		bridged := false
		if st.staged && st.cutover && st.newSigner != nil {
			bridge := Snapshot{Content: sshx.AppendKey(st.snap.Content, st.newSigner.PublicKey(), "keyrot rollback bridge"), Mode: st.snap.Mode}
			if err := r.restoreServer(rctx, st, bridge); err != nil {
				errs = append(errs, fmt.Errorf("re-authorize old key for rollback: %w (manual restore from %s)", err, st.snap.BackupRef))
			} else {
				bridged = true
				done = append(done, "old key re-authorized alongside the new one")
			}
		}
		if st.cutover && len(errs) == 0 {
			if _, err := r.Keys.Point(st.oldPath); err != nil {
				errs = append(errs, fmt.Errorf("repoint client key: %w", err))
			} else {
				done = append(done, "client key pointer restored")
			}
		}
		if bridged && len(errs) == 0 {
			// Same reason as the grace before REVOKE: a job that loaded the NEW key just before
			// the repoint may authenticate after the restore removes it.
			if d := graceWait(rctx, r.Cfg.Grace); d != "" {
				done = append(done, d)
			}
		}
		if st.staged && len(errs) == 0 {
			if err := r.restoreServer(rctx, st, st.snap); err != nil {
				errs = append(errs, fmt.Errorf("restore authorized_keys: %w (manual restore from %s)", err, st.snap.BackupRef))
			} else {
				done = append(done, "authorized_keys restored")
			}
		}
		if st.cutover && !bridged && len(errs) > 0 {
			// Clients deliberately stay on the new key: it is the one the server is known to
			// accept after REVOKE. Moving them to the old key now could turn a failed rollback
			// into an outage.
			done = append(done, "clients left on the new key (still authorized)")
		}
		if st.newPath != "" && len(errs) == 0 {
			if err := r.Keys.Discard(st.newPath); err != nil {
				errs = append(errs, fmt.Errorf("discard new key: %w", err))
			} else {
				done = append(done, "new key discarded")
			}
		}
		if len(errs) == 0 && st.oldSigner != nil && st.staged {
			// What rollback restores is *authentication* with the old key, so that is what must pass.
			if err := r.Prober.VerifyAuth(rctx, st.oldSigner); err != nil {
				errs = append(errs, fmt.Errorf("old key does not authenticate after rollback: %w", err))
			} else if _, err := r.Prober.VerifyTransfer(rctx, st.oldSigner, r.Cfg.RunID+"-rollback"); err != nil {
				done = append(done, "old key authenticates (WARNING: transfer still fails: "+err.Error()+")")
			} else {
				done = append(done, "old key verified (auth + transfer)")
			}
		}
		return joinDetail(done), errors.Join(errs...)
	})
	res.RolledBack = err == nil
	if err != nil {
		res.RollbackError = err.Error()
	}
}

// restoreServer restores snap through the control session, reconnecting with the old key and
// then the new key if the session has died.
func (r *Rotator) restoreServer(ctx context.Context, st *state, snap Snapshot) error {
	if st.server != nil {
		if err := st.server.Restore(ctx, snap); err == nil {
			return nil
		}
		_ = st.server.Close()
		st.server = nil
	}
	var lastErr error
	for _, s := range []ssh.Signer{st.oldSigner, st.newSigner} {
		if s == nil {
			continue
		}
		srv, err := r.OpenServer(ctx, s)
		if err != nil {
			lastErr = err
			continue
		}
		st.server = srv
		if err := srv.Restore(ctx, snap); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func (r *Rotator) event(action, result, oldFP, newFP string, err error, details map[string]string) {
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
	if details != nil && details["detail"] == "" {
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

func fpOf(s ssh.Signer) string {
	if s == nil {
		return ""
	}
	return ssh.FingerprintSHA256(s.PublicKey())
}

func joinDetail(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "; "
		}
		out += p
	}
	return out
}

// graceWait pauses for grace (unless ctx ends first) and describes the pause for the step detail.
func graceWait(ctx context.Context, grace time.Duration) string {
	if grace <= 0 {
		return ""
	}
	select {
	case <-time.After(grace):
		return fmt.Sprintf("waited %s for in-flight jobs on the new key", grace)
	case <-ctx.Done():
		return ""
	}
}

// GraceWait is graceWait for the certificate engine.
func GraceWait(ctx context.Context, grace time.Duration) string { return graceWait(ctx, grace) }
