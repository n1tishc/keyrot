package campaign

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

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// fakeVendor is a vendor's SFTP server as keyrot's logins see it.
type fakeVendor struct {
	mu       sync.Mutex
	accepts  map[string]bool // fingerprints on our account
	blocked  bool
	logins   int
	failures int
}

func (f *fakeVendor) login(signer ssh.Signer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	if f.blocked {
		f.failures++
		return errors.New("ssh: handshake failed: EOF")
	}
	if !f.accepts[ssh.FingerprintSHA256(signer.PublicKey())] {
		f.failures++
		return fmt.Errorf("ssh: unable to authenticate: %w", sshx.ErrAuthFailed)
	}
	return nil
}

func (f *fakeVendor) VerifyTransfer(_ context.Context, s ssh.Signer, _ string) (sshx.TransferProof, error) {
	return sshx.TransferProof{}, f.login(s)
}
func (f *fakeVendor) VerifyAuth(_ context.Context, s ssh.Signer) error { return f.login(s) }

func (f *fakeVendor) set(fps ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accepts = map[string]bool{}
	for _, fp := range fps {
		f.accepts[fp] = true
	}
}

// vendorRig: our key store with a seeded key on each endpoint, and a vendor per endpoint.
func vendorRig(t *testing.T, r *rig, names ...string) (*Engine, map[string]*fakeVendor, string, string) {
	t.Helper()
	keysDir, logPath := t.TempDir(), filepath.Join(t.TempDir(), "transfers.jsonl")
	vendors := map[string]*fakeVendor{}
	var targets []VendorTarget
	for _, n := range names {
		k := rotate.FileKeys{KeysDir: keysDir, Endpoint: n}
		s, path, err := k.Generate("seed")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Point(path); err != nil {
			t.Fatal(err)
		}
		vendors[n] = &fakeVendor{}
		vendors[n].set(ssh.FingerprintSHA256(s.PublicKey()))
		targets = append(targets, VendorTarget{Endpoint: n, Vendor: strings.ToUpper(n), Account: "acme", Desk: r.desk, KeysDir: keysDir,
			Prober: vendors[n], TransferLog: logPath, Policy: OutPolicy{RemindAfter: 3 * day, EscalateAfter: 7 * day, StuckAfter: 21 * day,
				Grace: 24 * time.Hour, RecheckOld: 24 * time.Hour, Budget: 2, Window: 5 * day, MinRSABits: 3072,
				AllowedTypes: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSA}}})
	}
	e := r.mustEngine()
	e.AddVendors(targets)
	return e, vendors, keysDir, logPath
}

func current(t *testing.T, keysDir, endpoint string) string {
	t.Helper()
	s, _, err := (rotate.FileKeys{KeysDir: keysDir, Endpoint: endpoint}).Current()
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(s.PublicKey())
}

// TestOutboundEngineTwoVendorsSameAccount: atlas and corvid both know us as "acme"; their key
// changes, tickets and keys must never mix.
func TestOutboundEngineTwoVendorsSameAccount(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e, _, keysDir, _ := vendorRig(t, r, "atlas", "corvid")
	a, err := e.StartOut(ctx, "atlas", "KEY_TOO_OLD")
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.StartOut(ctx, "corvid", "KEY_TOO_OLD")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == c.ID || a.TicketID == c.TicketID || a.NewFP == c.NewFP || filepath.Dir(a.NewPath) != filepath.Join(keysDir, "atlas") {
		t.Fatalf("mixed up: %+v\n%+v", a, c)
	}
	if _, err := e.StartOut(ctx, "atlas", ""); err == nil {
		t.Fatal("second open key change on atlas accepted")
	}
	atlas := desk.NewClient(r.desk.BaseURL, desk.VendorUser("atlas"))
	seen, err := atlas.List(ctx, desk.Filter{})
	if err != nil || len(seen) != 1 || seen[0].Ref != a.ID || seen[0].Comments[0].PublicKey != a.NewLine {
		t.Fatalf("atlas sees %+v (%v)", seen, err)
	}
}

// TestOutboundEngineRSAVendorThenCutover: refused key deleted, RSA key generated and sent, then
// proven by our own logins, and our jobs moved to it.
func TestOutboundEngineRSAVendorThenCutover(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e, vs, keysDir, _ := vendorRig(t, r, "bering")
	oldFP := current(t, keysDir, "bering")
	rot, err := e.StartOut(ctx, "bering", "")
	if err != nil {
		t.Fatal(err)
	}
	bering := desk.NewClient(r.desk.BaseURL, desk.VendorUser("bering"))
	if _, err := bering.Comment(ctx, rot.TicketID, desk.NewComment{Action: desk.ActionKeyRejected,
		Body: "Our security standard accepts only RSA keys of at least 4096 bits for SFTP accounts. We cannot install a ssh-ed25519 key."}); err != nil {
		t.Fatal(err)
	}
	if err := e.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rot.NewPath); !os.IsNotExist(err) {
		t.Fatalf("refused key still on disk: %v", err)
	}
	outs, _ := e.OutRotations(ctx, false)
	got := outs[0]
	tk, _ := r.desk.Get(ctx, rot.TicketID)
	last := tk.Comments[len(tk.Comments)-1]
	if got.KeyType != "rsa-4096" || last.Action != desk.ActionAddKey || !strings.HasPrefix(last.PublicKey, "ssh-rsa ") || last.PublicKey != got.NewLine {
		t.Fatalf("want an RSA-4096 key sent: %+v / %+v", got, last)
	}
	for _, c := range tk.Comments {
		if strings.Contains(c.Body+c.PublicKey, "PRIVATE KEY") {
			t.Fatal("a private key on the desk")
		}
	}
	// The vendor adds it next to ours; keyrot proves both and moves our jobs.
	vs["bering"].set(oldFP, got.NewFP)
	if _, err := bering.Comment(ctx, rot.TicketID, desk.NewComment{Action: desk.ActionKeyAdded, Body: "installed"}); err != nil {
		t.Fatal(err)
	}
	if err := e.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if cur := current(t, keysDir, "bering"); cur != got.NewFP {
		t.Fatalf("our jobs use %s, want the new key %s", cur, got.NewFP)
	}
	if vs["bering"].logins != 2 || vs["bering"].failures != 0 {
		t.Fatalf("logins %d failures %d: want the new key proven and the old key checked, nothing failed", vs["bering"].logins, vs["bering"].failures)
	}
	// A replay of the same look at the world does nothing more.
	if err := e.Reconcile(ctx); err != nil || vs["bering"].logins != 2 {
		t.Fatalf("replay logged in again (%d) %v", vs["bering"].logins, err)
	}
}

// TestOutboundEngineJobsFailThenBlocked: our jobs say the old key is dead (cut over with no
// login of ours), and a blocked IP halts keyrot for good.
func TestOutboundEngineJobsFailThenBlocked(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e, vs, keysDir, logPath := vendorRig(t, r, "atlas")
	oldFP := current(t, keysDir, "atlas")
	rot, err := e.StartOut(ctx, "atlas", "")
	if err != nil {
		t.Fatal(err)
	}
	r.real = r.real.Add(time.Minute) // an hour of sim time
	if err := outlog.Append(logPath, outlog.Transfer{SimTime: r.clock.Now(), Endpoint: "atlas", Fingerprint: oldFP, ErrorKind: sshx.KindAuthFailed, Error: "unable to authenticate"}); err != nil {
		t.Fatal(err)
	}
	if err := e.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if cur := current(t, keysDir, "atlas"); cur != rot.NewFP || vs["atlas"].logins != 0 {
		t.Fatalf("pointer on %s after %d logins: want the new key, no probes", cur, vs["atlas"].logins)
	}

	// A second vendor change where the vendor blocks us mid-proof.
	r2 := newRig(t)
	e2, vs2, _, _ := vendorRig(t, r2, "corvid")
	rot2, _ := e2.StartOut(ctx, "corvid", "")
	vs2["corvid"].blocked = true
	corvid := desk.NewClient(r2.desk.BaseURL, desk.VendorUser("corvid"))
	_, _ = corvid.Comment(ctx, rot2.TicketID, desk.NewComment{Action: desk.ActionKeyAdded, Body: "ok"})
	for i := 0; i < 3; i++ {
		_ = e2.Reconcile(ctx)
	}
	outs, _ := e2.OutRotations(ctx, false)
	if vs2["corvid"].logins != 1 || outs[0].Halted != "" || outs[0].Unsure.IsZero() {
		t.Fatalf("logins %d, halted %q: want one attempt, then holding", vs2["corvid"].logins, outs[0].Halted)
	}
	r2.real = r2.real.Add(UnsureMax / 60) // the rig runs at x60; none of our jobs get through
	_ = e2.Reconcile(ctx)
	outs, _ = e2.OutRotations(ctx, false)
	if vs2["corvid"].logins != 1 || outs[0].Halted == "" {
		t.Fatalf("logins %d, halted %q: want no more attempts, and a halt", vs2["corvid"].logins, outs[0].Halted)
	}
	if _, err := e2.ResumeOut(ctx, "corvid", "vendor unblocked our IP"); err != nil {
		t.Fatal(err)
	}
	vs2["corvid"].blocked = false
	vs2["corvid"].set(rot2.OldFP, rot2.NewFP)
	if err := e2.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	outs, _ = e2.OutRotations(ctx, false)
	if vs2["corvid"].logins != 3 || outs[0].State != OutProving || outs[0].Halted != "" {
		t.Fatalf("after resume: %d logins, %s %q: want the proof redone (new + old) and a cutover", vs2["corvid"].logins, outs[0].State, outs[0].Halted)
	}
}
