package rotate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// ---- fakes ------------------------------------------------------------------------------------

// fakeHost is an in-memory "vendor": its authorized_keys decides which keys authenticate.
type fakeHost struct {
	content       []byte
	mode          uint32
	unreachable   bool
	failAdd       error
	failRemove    error
	failVerifyNew bool // transfers with any key other than oldFP fail even though auth works
	failVerifyAll bool // every transfer fails (environmental, e.g. upload dir not writable)
	oldFP         string
	ignoreRevoke  bool // simulate a server that keeps accepting the old key (e.g. key cached elsewhere)
	insecure      bool
	sessionDead   bool // control session dies: Restore via existing session fails
	opens         int
	backups       int
	onChange      func() // called after every change to the server's keys
}

func (h *fakeHost) changed() {
	if h.onChange != nil {
		h.onChange()
	}
}

func (h *fakeHost) authorized(s ssh.Signer) bool {
	return sshx.ContainsKey(h.content, ssh.FingerprintSHA256(s.PublicKey()))
}

type fakeServer struct{ h *fakeHost }

func (s fakeServer) Preflight(context.Context) error {
	if s.h.insecure {
		return fmt.Errorf("%w: /config/.ssh is mode 0777", sshx.ErrInsecurePermissions)
	}
	return nil
}
func (s fakeServer) Snapshot(context.Context) (Snapshot, error) {
	return Snapshot{Content: append([]byte(nil), s.h.content...), Mode: s.h.mode}, nil
}
func (s fakeServer) Backup(context.Context, Snapshot) (string, error) {
	s.h.backups++
	return "mem", nil
}
func (s fakeServer) Add(_ context.Context, pub ssh.PublicKey, c string) error {
	if s.h.failAdd != nil {
		return s.h.failAdd
	}
	s.h.content = sshx.AppendKey(s.h.content, pub, c)
	s.h.changed()
	return nil
}
func (s fakeServer) Remove(_ context.Context, fp string) error {
	if s.h.failRemove != nil {
		return s.h.failRemove
	}
	if s.h.ignoreRevoke {
		return nil
	}
	s.h.content, _ = sshx.RemoveKey(s.h.content, fp)
	s.h.changed()
	return nil
}
func (s fakeServer) Restore(_ context.Context, snap Snapshot) error {
	if s.h.sessionDead {
		s.h.sessionDead = false // only the old session is dead; a reconnect works
		return errors.New("session closed")
	}
	s.h.content = append([]byte(nil), snap.Content...)
	s.h.changed()
	return nil
}
func (s fakeServer) Close() error { return nil }

func (h *fakeHost) open(_ context.Context, signer ssh.Signer) (Server, error) {
	h.opens++
	if h.unreachable {
		return nil, errors.New("dial tcp: connection refused")
	}
	if !h.authorized(signer) {
		return nil, fmt.Errorf("x: %w", sshx.ErrAuthFailed)
	}
	return fakeServer{h}, nil
}

type fakeProber struct{ h *fakeHost }

func (p fakeProber) VerifyTransfer(_ context.Context, s ssh.Signer, _ string) (sshx.TransferProof, error) {
	if !p.h.authorized(s) {
		return sshx.TransferProof{}, fmt.Errorf("x: %w", sshx.ErrAuthFailed)
	}
	if p.h.failVerifyAll {
		return sshx.TransferProof{}, errors.New("upload: permission denied")
	}
	if p.h.failVerifyNew && ssh.FingerprintSHA256(s.PublicKey()) != p.h.oldFP {
		return sshx.TransferProof{}, errors.New("checksum mismatch")
	}
	return sshx.TransferProof{Bytes: 10, SHA256: "0123456789abcdef"}, nil
}
func (p fakeProber) VerifyAuth(_ context.Context, s ssh.Signer) error {
	if !p.h.authorized(s) {
		return fmt.Errorf("x: %w", sshx.ErrAuthFailed)
	}
	return nil
}
func (p fakeProber) ExpectRejected(_ context.Context, s ssh.Signer) error {
	if p.h.authorized(s) {
		return errors.New("still ACCEPTED")
	}
	return nil
}

type fakeKeys struct {
	keys      map[string]ssh.Signer
	current   string
	n         int
	discarded []string
	failPoint bool
	onPoint   func()
}

func newSigner(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (k *fakeKeys) Current() (ssh.Signer, string, error) { return k.keys[k.current], k.current, nil }
func (k *fakeKeys) Generate(string) (ssh.Signer, string, error) {
	k.n++
	p := fmt.Sprintf("new-%d", k.n)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	k.keys[p] = s
	return s, p, nil
}
func (k *fakeKeys) Point(p string) (string, error) {
	if k.failPoint {
		return "", errors.New("symlink: read-only file system")
	}
	prev := k.current
	k.current = p
	if k.onPoint != nil {
		k.onPoint()
	}
	return prev, nil
}
func (k *fakeKeys) Discard(p string) error { k.discarded = append(k.discarded, p); return nil }

// ---- harness ----------------------------------------------------------------------------------

type harness struct {
	host   *fakeHost
	keys   *fakeKeys
	old    ssh.Signer
	other  ssh.PublicKey // unrelated key that must survive every rotation/rollback
	log    *eventlog.Logger
	logDir string
}

func newHarness(t *testing.T) *harness {
	old := newSigner(t)
	other := newSigner(t).PublicKey()
	content := sshx.AppendKey(sshx.AppendKey(nil, other, "vendor-monitoring"), old.PublicKey(), "old")
	dir := t.TempDir()
	lg, err := eventlog.Open(filepath.Join(dir, "audit.log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	return &harness{
		host:   &fakeHost{content: content, mode: 0o600, oldFP: ssh.FingerprintSHA256(old.PublicKey())},
		keys:   &fakeKeys{keys: map[string]ssh.Signer{"old": old}, current: "old"},
		old:    old,
		other:  other,
		log:    lg,
		logDir: dir,
	}
}

func (h *harness) run(t *testing.T, dry bool) Result { return h.runCfg(t, Config{DryRun: dry}) }

func (h *harness) runCfg(t *testing.T, cfg Config) Result {
	cfg.Endpoint, cfg.Account, cfg.RunID = "vendor-a", "svc", "run1"
	r := &Rotator{
		Cfg:        cfg,
		OpenServer: h.host.open,
		Prober:     fakeProber{h.host},
		Keys:       h.keys,
		Log:        h.log,
	}
	return r.Run(context.Background())
}

func (h *harness) events(t *testing.T) []eventlog.Event {
	ev, _, err := eventlog.ReadAll(filepath.Join(h.logDir, "audit.log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func (h *harness) assertOriginalState(t *testing.T, orig []byte) {
	t.Helper()
	if string(h.host.content) != string(orig) {
		t.Errorf("authorized_keys not restored:\n got %q\nwant %q", h.host.content, orig)
	}
	if h.keys.current != "old" {
		t.Errorf("client pointer = %q, want old", h.keys.current)
	}
}

// ---- tests ------------------------------------------------------------------------------------

func TestRotateSuccess(t *testing.T) {
	h := newHarness(t)
	res := h.run(t, false)
	if res.Status != StatusSuccess {
		t.Fatalf("status = %s (%s at %s)", res.Status, res.Error, res.FailedStep)
	}
	if h.host.authorized(h.old) {
		t.Error("old key still authorized")
	}
	newKey := h.keys.keys[h.keys.current]
	if h.keys.current == "old" || !h.host.authorized(newKey) {
		t.Error("client not cut over to an authorized new key")
	}
	if !sshx.ContainsKey(h.host.content, ssh.FingerprintSHA256(h.other)) {
		t.Error("unrelated key was removed")
	}
	if res.OldFingerprint == "" || res.NewFingerprint == "" || res.OldFingerprint == res.NewFingerprint {
		t.Errorf("fingerprints: %s -> %s", res.OldFingerprint, res.NewFingerprint)
	}
	wantSteps := []Step{StepPreflight, StepGenerate, StepStage, StepVerifyNew, StepCutover, StepRevoke, StepVerifyRevoked}
	if len(res.Steps) != len(wantSteps) {
		t.Fatalf("steps = %+v", res.Steps)
	}
	for i, s := range wantSteps {
		if res.Steps[i].Step != s || !res.Steps[i].OK {
			t.Errorf("step %d = %+v, want %s ok", i, res.Steps[i], s)
		}
	}
	ev := h.events(t)
	if last := ev[len(ev)-1]; last.Action != "ROTATE_COMPLETE" || last.Result != eventlog.ResultOK ||
		last.OldFingerprint != res.OldFingerprint || last.NewFingerprint != res.NewFingerprint {
		t.Errorf("last event = %+v", last)
	}
}

func TestRollbackScenarios(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(h *harness)
		failedStep Step
		rolledBack bool
		kind       string
	}{
		{"preflight: auth fails (StrictModes)", func(h *harness) { h.host.content = nil }, StepPreflight, false, sshx.KindAuthFailed},
		{"preflight: insecure perms", func(h *harness) { h.host.insecure = true }, StepPreflight, false, sshx.KindInsecurePermissions},
		{"preflight: unreachable", func(h *harness) { h.host.unreachable = true }, StepPreflight, false, ""},
		{"preflight: baseline transfer already broken", func(h *harness) { h.host.failVerifyAll = true }, StepPreflight, false, ""},
		{"stage fails", func(h *harness) { h.host.failAdd = errors.New("disk quota exceeded") }, StepStage, true, ""},
		{"new key transfer fails", func(h *harness) { h.host.failVerifyNew = true }, StepVerifyNew, true, ""},
		{"cutover fails", func(h *harness) { h.keys.failPoint = true }, StepCutover, true, ""},
		{"revoke fails", func(h *harness) { h.host.failRemove = errors.New("permission denied") }, StepRevoke, true, ""},
		{"old key still accepted", func(h *harness) { h.host.ignoreRevoke = true }, StepVerifyRevoked, true, ""},
		{"control session dead at rollback", func(h *harness) {
			h.host.ignoreRevoke = true
			h.host.sessionDead = true
		}, StepVerifyRevoked, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			c.setup(h)
			orig := append([]byte(nil), h.host.content...)
			res := h.run(t, false)
			if res.Status != StatusFailed || res.FailedStep != c.failedStep {
				t.Fatalf("status=%s failed_step=%s err=%s", res.Status, res.FailedStep, res.Error)
			}
			if res.RolledBack != c.rolledBack {
				t.Fatalf("rolled_back=%v want %v (rollback err: %s)", res.RolledBack, c.rolledBack, res.RollbackError)
			}
			if c.kind != "" && res.ErrorKind != c.kind {
				t.Errorf("error kind = %s, want %s", res.ErrorKind, c.kind)
			}
			h.assertOriginalState(t, orig)
			if c.rolledBack && len(h.keys.discarded) != 1 {
				t.Errorf("new key not discarded: %v", h.keys.discarded)
			}
			ev := h.events(t)
			if last := ev[len(ev)-1]; last.Action != "ROTATE_FAILED" {
				t.Errorf("last event = %s", last.Action)
			}
		})
	}
}

func TestDrillFailuresRollBackAtEveryStep(t *testing.T) {
	for _, step := range []Step{StepStage, StepVerifyNew, StepCutover, StepRevoke, StepVerifyRevoked} {
		t.Run(string(step), func(t *testing.T) {
			h := newHarness(t)
			orig := append([]byte(nil), h.host.content...)
			res := h.runCfg(t, Config{FailAt: step})
			if res.Status != StatusFailed || res.FailedStep != step || !res.RolledBack {
				t.Fatalf("status=%s step=%s rolled_back=%v rb_err=%s", res.Status, res.FailedStep, res.RolledBack, res.RollbackError)
			}
			if !errors.Is(errors.New(res.Error), ErrDrill) && res.Error == "" {
				t.Fatal("missing drill error")
			}
			h.assertOriginalState(t, orig)
		})
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	h := newHarness(t)
	orig := append([]byte(nil), h.host.content...)
	res := h.run(t, true)
	if res.Status != StatusPlanned || len(res.Plan) == 0 {
		t.Fatalf("status = %s plan=%v", res.Status, res.Plan)
	}
	h.assertOriginalState(t, orig)
	if h.keys.n != 0 || h.host.backups != 0 {
		t.Error("dry run generated a key or wrote a backup")
	}
}

// The zero-downtime invariant: at every instant (after every server change and every client
// repoint), the key jobs would load from <endpoint>.current is authorized on the server. It must
// hold through a successful rotation AND through a rollback after clients have cut over.
func TestNoAuthGapDuringRotationOrRollback(t *testing.T) {
	for _, failAt := range []Step{"", StepStage, StepVerifyNew, StepCutover, StepRevoke, StepVerifyRevoked} {
		t.Run("fail-at-"+string(failAt), func(t *testing.T) {
			h := newHarness(t)
			var gaps []string
			check := func(what string) func() {
				return func() {
					if !h.host.authorized(h.keys.keys[h.keys.current]) {
						gaps = append(gaps, fmt.Sprintf("%s: client key %q not authorized", what, h.keys.current))
					}
				}
			}
			h.host.onChange, h.keys.onPoint = check("server change"), check("client repoint")
			res := h.runCfg(t, Config{FailAt: failAt})
			if failAt != "" && !res.RolledBack {
				t.Fatalf("expected a rolled-back failure: %+v", res)
			}
			if len(gaps) > 0 {
				t.Fatalf("transfers would fail during the run:\n%s", strings.Join(gaps, "\n"))
			}
		})
	}
}

// A job that loaded the NEW key just before rollback repoints clients may authenticate after the
// restore removes that key, so rollback waits the grace period in between (as before REVOKE).
func TestRollbackWaitsGraceBeforeRemovingNewKey(t *testing.T) {
	const grace = 40 * time.Millisecond
	h := newHarness(t)
	var repointAt, removeAt time.Time
	h.keys.onPoint = func() { repointAt, removeAt = time.Now(), time.Time{} } // keep the last repoint (rollback)
	h.host.onChange = func() {
		if !repointAt.IsZero() && removeAt.IsZero() {
			removeAt = time.Now()
		}
	}
	res := h.runCfg(t, Config{FailAt: StepVerifyRevoked, Grace: grace})
	if !res.RolledBack {
		t.Fatalf("expected a rolled-back failure: %+v", res)
	}
	if repointAt.IsZero() || removeAt.IsZero() {
		t.Fatalf("repoint at %v, restore at %v", repointAt, removeAt)
	}
	if gap := removeAt.Sub(repointAt); gap < grace {
		t.Errorf("new key removed %v after clients moved back, want >= %v", gap, grace)
	}
	last := res.Steps[len(res.Steps)-1]
	if last.Step != StepRollback || !strings.Contains(last.Detail, "waited") {
		t.Errorf("rollback detail = %q", last.Detail)
	}
}
