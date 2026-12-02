// Package ssmkeys edits ~/.ssh/authorized_keys on servers WE operate through AWS Systems Manager
// Run Command (AWS-RunShellScript), instead of through an SSH session.
//
// Why: the control channel is IAM, independent of the SSH key being rotated. There is no
// chicken-and-egg (revoking the key cannot cut off the tool doing the revoking), no inbound SSH
// needed for administration, and every command is recorded by SSM/CloudTrail. It works for EC2
// and for non-EC2 "hybrid" nodes (on-prem SFTP gateways, other clouds) registered with an
// activation. Verification still goes over real SFTP with strict host key checking.
//
// Every script is built from fixed text plus values keyrot controls: the account name is
// validated, and file content travels base64-encoded, so nothing from authorized_keys or the
// inventory is ever interpreted by the shell.
package ssmkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// API is the subset of the SSM client keyrot uses (a fake implements it in tests).
type API interface {
	SendCommand(ctx context.Context, in *ssm.SendCommandInput, opts ...func(*ssm.Options)) (*ssm.SendCommandOutput, error)
	GetCommandInvocation(ctx context.Context, in *ssm.GetCommandInvocationInput, opts ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error)
}

// NewAPI returns an SSM client for region using the default credential chain.
func NewAPI(ctx context.Context, region string) (*ssm.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	return ssm.NewFromConfig(cfg), nil
}

var validAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Runner executes shell scripts on one managed node and waits for the result.
type Runner struct {
	API        API
	InstanceID string        // i-… (EC2) or mi-… (hybrid node)
	Comment    string        // shown in the SSM console / CloudTrail, e.g. "keyrot <run id>"
	Poll       time.Duration // default 1s
	Timeout    time.Duration // default 90s
}

// CommandError is a script that ran but failed on the node.
type CommandError struct {
	Status string
	Code   int32
	Stderr string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("ssm command %s (exit %d): %s", e.Status, e.Code, strings.TrimSpace(e.Stderr))
}

// Run sends script and returns its stdout.
func (r Runner) Run(ctx context.Context, script string) (string, error) {
	timeout, poll := r.Timeout, r.Poll
	if timeout == 0 {
		timeout = 90 * time.Second
	}
	if poll == 0 {
		poll = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := r.API.SendCommand(ctx, &ssm.SendCommandInput{
		DocumentName:   aws.String("AWS-RunShellScript"),
		InstanceIds:    []string{r.InstanceID},
		Parameters:     map[string][]string{"commands": {"set -eu", script}},
		Comment:        aws.String(truncate(r.Comment, 100)),
		TimeoutSeconds: aws.Int32(int32(timeout.Seconds())),
	})
	if err != nil {
		return "", fmt.Errorf("ssm send-command to %s: %w", r.InstanceID, err)
	}
	id := aws.ToString(out.Command.CommandId)
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("ssm command %s on %s: %w", id, r.InstanceID, ctx.Err())
		case <-time.After(poll):
		}
		inv, err := r.API.GetCommandInvocation(ctx, &ssm.GetCommandInvocationInput{CommandId: &id, InstanceId: &r.InstanceID})
		var notYet *types.InvocationDoesNotExist
		if errors.As(err, &notYet) {
			continue // the invocation is registered asynchronously
		}
		if err != nil {
			return "", fmt.Errorf("ssm get-command-invocation %s: %w", id, err)
		}
		switch inv.Status {
		case types.CommandInvocationStatusSuccess:
			return aws.ToString(inv.StandardOutputContent), nil
		case types.CommandInvocationStatusPending, types.CommandInvocationStatusInProgress, types.CommandInvocationStatusDelayed:
			continue
		default:
			return aws.ToString(inv.StandardOutputContent), &CommandError{Status: string(inv.Status), Code: inv.ResponseCode,
				Stderr: aws.ToString(inv.StandardErrorContent)}
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Server implements rotate.Server for an account on a managed node.
type Server struct {
	run      Runner
	account  string
	endpoint string
	runID    string
	localDir string
}

// Open returns a rotate.OpenServerFunc. The signer is ignored: the control channel is IAM.
func Open(api API, instanceID, account, endpoint, runID, localBackupDir string) rotate.OpenServerFunc {
	return func(_ context.Context, _ ssh.Signer) (rotate.Server, error) {
		if !validAccount.MatchString(account) {
			return nil, fmt.Errorf("account %q is not a valid POSIX user name", account)
		}
		return &Server{run: Runner{API: api, InstanceID: instanceID, Comment: "keyrot " + runID},
			account: account, endpoint: endpoint, runID: runID, localDir: localBackupDir}, nil
	}
}

// prelude resolves the account's home and authorized_keys path on the node.
func (s *Server) prelude() string {
	return fmt.Sprintf(`H=$(getent passwd %[1]s | cut -d: -f6); [ -n "$H" ] || { echo "no such user %[1]s" >&2; exit 3; }
F="$H/.ssh/authorized_keys"`, s.account)
}

// Preflight checks the node answers and that StrictModes would accept keys for the account.
func (s *Server) Preflight(ctx context.Context) error {
	out, err := s.run.Run(ctx, s.prelude()+`
for p in "$H" "$H/.ssh" "$F"; do stat -c '%a %n' "$p"; done`)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		mode, path, ok := strings.Cut(line, " ")
		m, perr := strconv.ParseUint(mode, 8, 32)
		if !ok || perr != nil {
			return fmt.Errorf("unexpected stat output %q", line)
		}
		if m&0o022 != 0 {
			return fmt.Errorf("%w: %s is mode %#o; sshd StrictModes would reject all keys (fix: chmod go-w %s)",
				sshx.ErrInsecurePermissions, path, m, path)
		}
	}
	return nil
}

// read returns authorized_keys and its mode.
func (s *Server) read(ctx context.Context) ([]byte, uint32, error) {
	out, err := s.run.Run(ctx, s.prelude()+`
stat -c '%a' "$F"; base64 "$F" | tr -d '\n'; echo`)
	if err != nil {
		return nil, 0, err
	}
	modeLine, b64, _ := strings.Cut(out, "\n")
	m, err := strconv.ParseUint(strings.TrimSpace(modeLine), 8, 32)
	if err != nil {
		return nil, 0, fmt.Errorf("unexpected mode %q", modeLine)
	}
	content, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, 0, fmt.Errorf("decode authorized_keys: %w", err)
	}
	return content, uint32(m), nil
}

// write atomically replaces authorized_keys (temp file in the same directory, owned by the
// account, then rename) and returns what is on disk afterwards.
func (s *Server) write(ctx context.Context, content []byte, mode uint32) ([]byte, error) {
	_, err := s.run.Run(ctx, s.prelude()+fmt.Sprintf(`
T="$F.keyrot.tmp"
printf '%%s' '%s' | base64 -d > "$T"
chown %s:"$(id -gn %s)" "$T"
chmod %o "$T"
mv -f "$T" "$F"`, base64.StdEncoding.EncodeToString(content), s.account, s.account, mode&0o777))
	if err != nil {
		return nil, err
	}
	after, _, err := s.read(ctx)
	return after, err
}

// Snapshot reads authorized_keys and its mode.
func (s *Server) Snapshot(ctx context.Context) (rotate.Snapshot, error) {
	content, mode, err := s.read(ctx)
	if err != nil {
		return rotate.Snapshot{}, err
	}
	return rotate.Snapshot{Content: content, Mode: mode}, nil
}

// Backup copies authorized_keys on the node and saves the snapshot locally.
func (s *Server) Backup(ctx context.Context, snap rotate.Snapshot) (string, error) {
	if _, err := s.run.Run(ctx, s.prelude()+fmt.Sprintf(`
cp -p "$F" "$F.keyrot-bak-%s"`, s.runID)); err != nil {
		return "", fmt.Errorf("remote backup: %w", err)
	}
	local := filepath.Join(s.localDir, s.endpoint, s.runID+".authorized_keys")
	if err := os.MkdirAll(filepath.Dir(local), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(local, snap.Content, 0o600); err != nil {
		return "", fmt.Errorf("local backup: %w", err)
	}
	return fmt.Sprintf("~%s/.ssh/authorized_keys.keyrot-bak-%s (on %s), %s (local)", s.account, s.runID,
		s.run.InstanceID, sshx.DisplayPath(local)), nil
}

func (s *Server) edit(ctx context.Context, change func([]byte) ([]byte, error), verify func([]byte) error) error {
	cur, mode, err := s.read(ctx)
	if err != nil {
		return err
	}
	next, err := change(cur)
	if err != nil {
		return err
	}
	after, err := s.write(ctx, next, mode)
	if err != nil {
		return err
	}
	return verify(after)
}

// Add authorizes pub (idempotent) and verifies it landed.
func (s *Server) Add(ctx context.Context, pub ssh.PublicKey, comment string) error {
	return s.edit(ctx, func(cur []byte) ([]byte, error) { return sshx.AppendKey(cur, pub, comment), nil },
		func(after []byte) error {
			if !sshx.ContainsKey(after, ssh.FingerprintSHA256(pub)) {
				return errors.New("new key not present after write")
			}
			return nil
		})
}

// Remove de-authorizes every entry with fingerprint and verifies it is gone.
func (s *Server) Remove(ctx context.Context, fingerprint string) error {
	return s.edit(ctx, func(cur []byte) ([]byte, error) {
		out, n := sshx.RemoveKey(cur, fingerprint)
		if n == 0 {
			return nil, fmt.Errorf("key %s not found in authorized_keys", fingerprint)
		}
		return out, nil
	}, func(after []byte) error {
		if sshx.ContainsKey(after, fingerprint) {
			return errors.New("old key still present after write")
		}
		return nil
	})
}

// Restore writes the snapshot back byte for byte with its original mode.
func (s *Server) Restore(ctx context.Context, snap rotate.Snapshot) error {
	after, err := s.write(ctx, snap.Content, snap.Mode)
	if err != nil {
		return err
	}
	if !bytes.Equal(after, snap.Content) {
		return errors.New("authorized_keys differs from snapshot after restore")
	}
	return nil
}

// Close is a no-op: there is no session to close.
func (s *Server) Close() error { return nil }

// ReadAuthorizedKeys is used by `keyrot scan` for ssm endpoints.
func ReadAuthorizedKeys(ctx context.Context, api API, instanceID, account string) ([]byte, []PathMode, error) {
	if !validAccount.MatchString(account) {
		return nil, nil, fmt.Errorf("account %q is not a valid POSIX user name", account)
	}
	s := &Server{run: Runner{API: api, InstanceID: instanceID, Comment: "keyrot scan"}, account: account}
	out, err := s.run.Run(ctx, s.prelude()+`
for p in "$H" "$H/.ssh" "$F"; do stat -c '%a %n' "$p"; done; echo ---; base64 "$F" | tr -d '\n'; echo`)
	if err != nil {
		return nil, nil, err
	}
	modesPart, b64, ok := strings.Cut(out, "---\n")
	if !ok {
		return nil, nil, fmt.Errorf("unexpected scan output")
	}
	var modes []PathMode
	for _, line := range strings.Split(strings.TrimSpace(modesPart), "\n") {
		mode, path, _ := strings.Cut(line, " ")
		if m, err := strconv.ParseUint(mode, 8, 32); err == nil {
			modes = append(modes, PathMode{Path: path, Mode: uint32(m)})
		}
	}
	content, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	return content, modes, err
}

// PathMode is a path's permission bits on the node.
type PathMode struct {
	Path string
	Mode uint32
}
