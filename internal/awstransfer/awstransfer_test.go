package awstransfer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	"github.com/aws/aws-sdk-go-v2/service/transfer/types"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// fakeTransfer is an in-memory Transfer Family user key store.
type fakeTransfer struct {
	keys map[string]string // id -> body
	n    int
}

func (f *fakeTransfer) DescribeUser(_ context.Context, in *transfer.DescribeUserInput, _ ...func(*transfer.Options)) (*transfer.DescribeUserOutput, error) {
	var ks []types.SshPublicKey
	ids := make([]string, 0, len(f.keys))
	for id := range f.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ks = append(ks, types.SshPublicKey{SshPublicKeyId: aws.String(id), SshPublicKeyBody: aws.String(f.keys[id]),
			DateImported: aws.Time(time.Now())})
	}
	return &transfer.DescribeUserOutput{ServerId: in.ServerId, User: &types.DescribedUser{UserName: in.UserName, SshPublicKeys: ks}}, nil
}

func (f *fakeTransfer) ImportSshPublicKey(_ context.Context, in *transfer.ImportSshPublicKeyInput, _ ...func(*transfer.Options)) (*transfer.ImportSshPublicKeyOutput, error) {
	f.n++
	id := fmt.Sprintf("key-%03d", f.n)
	f.keys[id] = aws.ToString(in.SshPublicKeyBody)
	return &transfer.ImportSshPublicKeyOutput{SshPublicKeyId: &id}, nil
}

func (f *fakeTransfer) DeleteSshPublicKey(_ context.Context, in *transfer.DeleteSshPublicKeyInput, _ ...func(*transfer.Options)) (*transfer.DeleteSshPublicKeyOutput, error) {
	id := aws.ToString(in.SshPublicKeyId)
	if _, ok := f.keys[id]; !ok {
		return nil, &types.ResourceNotFoundException{}
	}
	delete(f.keys, id)
	return &transfer.DeleteSshPublicKeyOutput{}, nil
}

func (f *fakeTransfer) has(s ssh.Signer) bool {
	fp := ssh.FingerprintSHA256(s.PublicKey())
	for _, b := range f.keys {
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(b)); err == nil && ssh.FingerprintSHA256(pub) == fp {
			return true
		}
	}
	return false
}

// prober: a key "works" iff it is registered.
type prober struct{ f *fakeTransfer }

func (p prober) VerifyTransfer(_ context.Context, s ssh.Signer, _ string) (sshx.TransferProof, error) {
	if !p.f.has(s) {
		return sshx.TransferProof{}, sshx.ErrAuthFailed
	}
	return sshx.TransferProof{Bytes: 1, SHA256: "0123456789abcdef"}, nil
}
func (p prober) VerifyAuth(_ context.Context, s ssh.Signer) error {
	if !p.f.has(s) {
		return sshx.ErrAuthFailed
	}
	return nil
}
func (p prober) ExpectRejected(_ context.Context, s ssh.Signer) error {
	if p.f.has(s) {
		return errors.New("still accepted")
	}
	return nil
}

type keys struct {
	cur  ssh.Signer
	prev ssh.Signer
	gen  map[string]ssh.Signer
}

func signer() ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	return s
}
func (k *keys) Current() (ssh.Signer, string, error) { return k.cur, "cur", nil }
func (k *keys) Generate(string) (ssh.Signer, string, error) {
	s := signer()
	k.gen["new"] = s
	return s, "new", nil
}
func (k *keys) Point(p string) (string, error) {
	k.prev, k.cur = k.cur, map[bool]ssh.Signer{true: k.gen["new"], false: k.prev}[p == "new"]
	return "cur", nil
}
func (k *keys) Discard(string) error { return nil }

func setup(t *testing.T) (*fakeTransfer, *keys, *rotate.Rotator, string) {
	old, vendorKey := signer(), signer()
	f := &fakeTransfer{keys: map[string]string{
		"key-old":    sshx.AuthorizedKeyLine(old.PublicKey(), "old"),
		"key-vendor": sshx.AuthorizedKeyLine(vendorKey.PublicKey(), "vendor monitoring"),
	}}
	k := &keys{cur: old, gen: map[string]ssh.Signer{}}
	dir := t.TempDir()
	lg, err := eventlog.Open(filepath.Join(dir, "audit.log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	r := &rotate.Rotator{
		Cfg:        rotate.Config{Endpoint: "aws", Account: "svc", RunID: "r1"},
		OpenServer: Open(f, "s-123", "svc", "aws", "r1", dir),
		Prober:     prober{f},
		Keys:       k,
		Log:        lg,
	}
	return f, k, r, sshx.AuthorizedKeyLine(vendorKey.PublicKey(), "vendor monitoring")
}

func TestRotateAgainstTransferFamily(t *testing.T) {
	f, k, r, vendorLine := setup(t)
	old := k.cur
	res := r.Run(context.Background())
	if res.Status != rotate.StatusSuccess {
		t.Fatalf("status %s: %s at %s", res.Status, res.Error, res.FailedStep)
	}
	if f.has(old) || !f.has(k.cur) || len(f.keys) != 2 {
		t.Fatalf("unexpected keys after rotation: %v", f.keys)
	}
	found := false
	for _, b := range f.keys {
		found = found || b == vendorLine
	}
	if !found {
		t.Fatal("unrelated vendor key was touched")
	}
}

func TestRollbackReconcilesTransferKeys(t *testing.T) {
	f, k, r, _ := setup(t)
	old := k.cur
	before := map[string]bool{}
	for _, b := range f.keys {
		before[b] = true
	}
	r.Cfg.FailAt = rotate.StepVerifyRevoked
	res := r.Run(context.Background())
	if res.Status != rotate.StatusFailed || !res.RolledBack {
		t.Fatalf("status=%s rolled_back=%v err=%s rb=%s", res.Status, res.RolledBack, res.Error, res.RollbackError)
	}
	if !f.has(old) || len(f.keys) != len(before) {
		t.Fatalf("keys not reconciled to snapshot: %v", f.keys)
	}
	for _, b := range f.keys {
		if !before[b] {
			t.Fatalf("unexpected key after rollback: %s", b)
		}
	}
}

// fakeAudit adds ListUsers with two pages.
type fakeAudit struct{ *fakeTransfer }

func (f fakeAudit) ListUsers(_ context.Context, in *transfer.ListUsersInput, _ ...func(*transfer.Options)) (*transfer.ListUsersOutput, error) {
	if in.NextToken == nil {
		return &transfer.ListUsersOutput{Users: []types.ListedUser{{UserName: aws.String("u1")}}, NextToken: aws.String("p2")}, nil
	}
	return &transfer.ListUsersOutput{Users: []types.ListedUser{{UserName: aws.String("u2")}}}, nil
}

func TestAuditServerMetrics(t *testing.T) {
	now := time.Now().UTC()
	old := signer()
	f := &fakeTransfer{keys: map[string]string{
		// created= tag wins over DateImported: 100 days old -> overdue (and therefore also due)
		"k1": sshx.AuthorizedKeyLine(old.PublicKey(), "keyrot created="+now.AddDate(0, 0, -100).Format("2006-01-02")),
		// 80 days -> due within 14
		"k2": sshx.AuthorizedKeyLine(signer().PublicKey(), "keyrot created="+now.AddDate(0, 0, -80).Format("2006-01-02")),
		// fresh (DateImported = now)
		"k3": sshx.AuthorizedKeyLine(signer().PublicKey(), "fresh"),
	}}
	p := inventory.DefaultPolicy
	m, findings, err := AuditServer(context.Background(), fakeAudit{f}, "s-1", p, now)
	if err != nil {
		t.Fatal(err)
	}
	// The fake returns the same 3 keys for both users (2 pages).
	if m.Users != 2 || m.Keys != 6 || m.KeysOverdue != 2 || m.KeysDueForRotation != 4 {
		t.Fatalf("metrics = %+v", m)
	}
	if m.PolicyViolations == 0 || len(findings) == 0 {
		t.Fatalf("expected KEY_TOO_OLD (+ DUPLICATE_KEY across users) violations, got %+v", findings)
	}
}
