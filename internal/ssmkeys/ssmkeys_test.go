package ssmkeys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/sshx"
)

// fakeNode plays a managed node: it keeps one authorized_keys file and answers the scripts
// keyrot sends, the way AWS-RunShellScript would.
type fakeNode struct {
	mu        sync.Mutex
	content   []byte
	mode      uint32
	dirMode   uint32
	scripts   []string
	pending   map[string]int // command id -> polls left before the invocation exists
	results   map[string]*ssm.GetCommandInvocationOutput
	failWrite bool
	n         int
}

var writeB64 = regexp.MustCompile(`printf '%s' '([A-Za-z0-9+/=]*)' \| base64 -d`)
var chmodRe = regexp.MustCompile(`chmod ([0-7]+) "\$T"`)

func (f *fakeNode) SendCommand(_ context.Context, in *ssm.SendCommandInput, _ ...func(*ssm.Options)) (*ssm.SendCommandOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	script := strings.Join(in.Parameters["commands"], "\n")
	f.scripts = append(f.scripts, script)
	f.n++
	id := fmt.Sprintf("cmd-%d", f.n)
	out := &ssm.GetCommandInvocationOutput{Status: types.CommandInvocationStatusSuccess}
	switch {
	case strings.Contains(script, "base64 -d"):
		if f.failWrite {
			out.Status, out.ResponseCode, out.StandardErrorContent = types.CommandInvocationStatusFailed, 1, aws.String("mv: read-only file system")
			break
		}
		m := writeB64.FindStringSubmatch(script)
		b, _ := base64.StdEncoding.DecodeString(m[1])
		f.content = b
		fmt.Sscanf(chmodRe.FindStringSubmatch(script)[1], "%o", &f.mode)
	case strings.Contains(script, "echo ---"): // scan
		out.StandardOutputContent = aws.String(fmt.Sprintf("755 /home/u\n%o /home/u/.ssh\n%o /home/u/.ssh/authorized_keys\n---\n%s\n",
			f.dirMode, f.mode, base64.StdEncoding.EncodeToString(f.content)))
	case strings.Contains(script, "stat -c '%a %n'"): // preflight
		out.StandardOutputContent = aws.String(fmt.Sprintf("755 /home/u\n%o /home/u/.ssh\n%o /home/u/.ssh/authorized_keys\n", f.dirMode, f.mode))
	case strings.Contains(script, "base64 \"$F\""): // read
		out.StandardOutputContent = aws.String(fmt.Sprintf("%o\n%s\n", f.mode, base64.StdEncoding.EncodeToString(f.content)))
	}
	if f.results == nil {
		f.results, f.pending = map[string]*ssm.GetCommandInvocationOutput{}, map[string]int{}
	}
	f.results[id], f.pending[id] = out, 1 // first poll: InvocationDoesNotExist, like the real API
	return &ssm.SendCommandOutput{Command: &types.Command{CommandId: aws.String(id)}}, nil
}

func (f *fakeNode) GetCommandInvocation(_ context.Context, in *ssm.GetCommandInvocationInput, _ ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := aws.ToString(in.CommandId)
	if f.pending[id] > 0 {
		f.pending[id]--
		return nil, &types.InvocationDoesNotExist{}
	}
	return f.results[id], nil
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return k
}

func open(t *testing.T, node *fakeNode, account string) *Server {
	t.Helper()
	srv, err := Open(node, "mi-0123456789abcdef0", account, "internal-gw", "run1", t.TempDir())(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := srv.(*Server)
	s.run.Poll = time.Millisecond
	return s
}

func TestAddRemoveRestoreRoundTrip(t *testing.T) {
	old := newKey(t)
	node := &fakeNode{content: []byte(sshx.AuthorizedKeyLine(old, "old") + "\n# keep me\n"), mode: 0o600, dirMode: 0o700}
	s := open(t, node, "svc_edt")
	ctx := context.Background()

	if err := s.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil || snap.Mode != 0o600 {
		t.Fatalf("snapshot: %v mode %o", err, snap.Mode)
	}
	if _, err := s.Backup(ctx, snap); err != nil {
		t.Fatal(err)
	}
	nk := newKey(t)
	if err := s.Add(ctx, nk, "keyrot created=2026-12-02"); err != nil {
		t.Fatal(err)
	}
	if !sshx.ContainsKey(node.content, ssh.FingerprintSHA256(old)) || !sshx.ContainsKey(node.content, ssh.FingerprintSHA256(nk)) {
		t.Fatal("overlap: both keys must be present")
	}
	if err := s.Remove(ctx, ssh.FingerprintSHA256(old)); err != nil {
		t.Fatal(err)
	}
	if sshx.ContainsKey(node.content, ssh.FingerprintSHA256(old)) || !strings.Contains(string(node.content), "# keep me") {
		t.Fatalf("remove must drop only the old key:\n%s", node.content)
	}
	if err := s.Restore(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if string(node.content) != string(snap.Content) || node.mode != 0o600 {
		t.Fatal("restore is not byte for byte")
	}
}

func TestPreflightCatchesStrictModes(t *testing.T) {
	node := &fakeNode{content: []byte("x\n"), mode: 0o600, dirMode: 0o777}
	err := open(t, node, "svc_edt").Preflight(context.Background())
	if !errors.Is(err, sshx.ErrInsecurePermissions) {
		t.Fatalf("want ErrInsecurePermissions, got %v", err)
	}
}

func TestFailedCommandSurfacesStderr(t *testing.T) {
	node := &fakeNode{content: []byte(sshx.AuthorizedKeyLine(newKey(t), "a") + "\n"), mode: 0o600, dirMode: 0o700, failWrite: true}
	err := open(t, node, "svc_edt").Add(context.Background(), newKey(t), "b")
	var ce *CommandError
	if !errors.As(err, &ce) || !strings.Contains(ce.Error(), "read-only file system") {
		t.Fatalf("want CommandError with stderr, got %v", err)
	}
}

func TestAccountNameIsValidated(t *testing.T) {
	_, err := Open(&fakeNode{}, "mi-1", "svc; rm -rf /", "e", "r", t.TempDir())(context.Background(), nil)
	if err == nil {
		t.Fatal("shell metacharacters in the account name must be refused")
	}
}

func TestContentNeverReachesTheShellUnencoded(t *testing.T) {
	// A hostile comment in authorized_keys must travel base64-encoded, never as shell text.
	evil := sshx.AuthorizedKeyLine(newKey(t), "x'; touch /tmp/pwned; echo '") + "\n"
	node := &fakeNode{content: []byte(evil), mode: 0o600, dirMode: 0o700}
	s := open(t, node, "svc_edt")
	if err := s.Add(context.Background(), newKey(t), "new"); err != nil {
		t.Fatal(err)
	}
	for _, sc := range node.scripts {
		if strings.Contains(sc, "pwned") {
			t.Fatalf("authorized_keys content appeared in a script:\n%s", sc)
		}
	}
}

func TestScanReadsKeysAndModes(t *testing.T) {
	k := newKey(t)
	node := &fakeNode{content: []byte(sshx.AuthorizedKeyLine(k, "c") + "\n"), mode: 0o600, dirMode: 0o700}
	content, modes, err := ReadAuthorizedKeys(context.Background(), node, "mi-1", "svc_edt")
	if err != nil {
		t.Fatal(err)
	}
	if !sshx.ContainsKey(content, ssh.FingerprintSHA256(k)) || len(modes) != 3 || modes[1].Mode != 0o700 {
		t.Fatalf("content/modes: %q %+v", content, modes)
	}
}
