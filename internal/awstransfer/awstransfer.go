// Package awstransfer is keyrot's AWS Transfer Family backend: the user's SSH keys live in the
// Transfer Family API (service-managed identities) instead of an authorized_keys file, so
// staging and revocation use ImportSshPublicKey / DeleteSshPublicKey. It implements
// rotate.Server, so the identical state machine (stage -> verify by SFTP -> cutover -> revoke ->
// verify rejected -> rollback) runs against AWS.
package awstransfer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	"github.com/aws/aws-sdk-go-v2/service/transfer/types"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// API is the subset of the Transfer Family API keyrot uses (satisfied by *transfer.Client).
type API interface {
	DescribeUser(ctx context.Context, in *transfer.DescribeUserInput, opts ...func(*transfer.Options)) (*transfer.DescribeUserOutput, error)
	ImportSshPublicKey(ctx context.Context, in *transfer.ImportSshPublicKeyInput, opts ...func(*transfer.Options)) (*transfer.ImportSshPublicKeyOutput, error)
	DeleteSshPublicKey(ctx context.Context, in *transfer.DeleteSshPublicKeyInput, opts ...func(*transfer.Options)) (*transfer.DeleteSshPublicKeyOutput, error)
}

// NewAPI builds a Transfer client from the default AWS credential chain.
func NewAPI(ctx context.Context, region string) (*transfer.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	return transfer.NewFromConfig(cfg), nil
}

// Key is one SSH public key registered for a Transfer Family user.
type Key struct {
	ID       string
	Body     string
	Imported time.Time
	Pub      ssh.PublicKey // nil if the body does not parse
	sshx.KeyInfo
}

// ListKeys returns the user's registered SSH public keys.
func ListKeys(ctx context.Context, api API, serverID, user string) ([]Key, error) {
	out, err := api.DescribeUser(ctx, &transfer.DescribeUserInput{ServerId: &serverID, UserName: &user})
	if err != nil {
		return nil, fmt.Errorf("transfer DescribeUser %s/%s: %w", serverID, user, err)
	}
	var keys []Key
	for _, k := range out.User.SshPublicKeys {
		key := Key{ID: aws.ToString(k.SshPublicKeyId), Body: strings.TrimSpace(aws.ToString(k.SshPublicKeyBody)),
			Imported: aws.ToTime(k.DateImported).UTC()}
		if pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(key.Body)); err == nil {
			key.Pub = pub
			key.KeyInfo = sshx.Describe(pub, comment)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// Server implements rotate.Server against a Transfer Family user.
type Server struct {
	API      API
	ServerID string
	User     string
	Endpoint string // keyrot endpoint name (for backups)
	RunID    string
	LocalDir string // local backup directory
}

// Open returns a rotate.OpenServerFunc. The "control session" for AWS is API access (IAM), so
// it does not depend on the SSH key being rotated - rollback can always reach the key store.
func Open(api API, serverID, user, endpoint, runID, localDir string) rotate.OpenServerFunc {
	return func(context.Context, ssh.Signer) (rotate.Server, error) {
		return &Server{API: api, ServerID: serverID, User: user, Endpoint: endpoint, RunID: runID, LocalDir: localDir}, nil
	}
}

// Preflight verifies API access to the user. (No StrictModes analogue: AWS owns the key store.)
func (s *Server) Preflight(ctx context.Context) error {
	_, err := ListKeys(ctx, s.API, s.ServerID, s.User)
	return err
}

// Snapshot renders the registered keys as authorized_keys-style text (one body per line), so the
// state machine's generic checks (e.g. "is the current key present?") work unchanged.
func (s *Server) Snapshot(ctx context.Context) (rotate.Snapshot, error) {
	keys, err := ListKeys(ctx, s.API, s.ServerID, s.User)
	if err != nil {
		return rotate.Snapshot{}, err
	}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.Body)
		b.WriteByte('\n')
	}
	return rotate.Snapshot{Content: []byte(b.String())}, nil
}

// Backup writes the snapshot locally as JSON (AWS has no file to copy next to).
func (s *Server) Backup(_ context.Context, snap rotate.Snapshot) (string, error) {
	path := filepath.Join(s.LocalDir, s.Endpoint, s.RunID+".transfer-keys.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	data, _ := json.MarshalIndent(map[string]any{
		"server_id": s.ServerID, "user": s.User, "taken_at": time.Now().UTC(),
		"ssh_public_keys": strings.Split(strings.TrimSpace(string(snap.Content)), "\n"),
	}, "", "  ")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return sshx.DisplayPath(path) + " (local)", nil
}

// Add imports pub (idempotent).
func (s *Server) Add(ctx context.Context, pub ssh.PublicKey, comment string) error {
	keys, err := ListKeys(ctx, s.API, s.ServerID, s.User)
	if err != nil {
		return err
	}
	fp := ssh.FingerprintSHA256(pub)
	for _, k := range keys {
		if k.Fingerprint == fp {
			return nil
		}
	}
	body := sshx.AuthorizedKeyLine(pub, comment)
	if _, err := s.API.ImportSshPublicKey(ctx, &transfer.ImportSshPublicKeyInput{
		ServerId: &s.ServerID, UserName: &s.User, SshPublicKeyBody: &body}); err != nil {
		return fmt.Errorf("transfer ImportSshPublicKey: %w", err)
	}
	return nil
}

// Remove deletes every registered key with fingerprint.
func (s *Server) Remove(ctx context.Context, fingerprint string) error {
	keys, err := ListKeys(ctx, s.API, s.ServerID, s.User)
	if err != nil {
		return err
	}
	n := 0
	for _, k := range keys {
		if k.Fingerprint != fingerprint {
			continue
		}
		if err := s.delete(ctx, k.ID); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("key %s not registered for %s", fingerprint, s.User)
	}
	return nil
}

// Restore reconciles the user's keys back to the snapshot: import missing, delete extra.
func (s *Server) Restore(ctx context.Context, snap rotate.Snapshot) error {
	want := map[string]string{} // fingerprint -> body
	for _, ak := range sshx.ParseAuthorizedKeys(snap.Content) {
		if ak.Valid() {
			want[ak.Fingerprint] = strings.TrimSpace(ak.Raw)
		}
	}
	keys, err := ListKeys(ctx, s.API, s.ServerID, s.User)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	var errs []error
	for _, k := range keys {
		have[k.Fingerprint] = true
		if _, ok := want[k.Fingerprint]; !ok {
			errs = append(errs, s.delete(ctx, k.ID))
		}
	}
	for fp, body := range want {
		if !have[fp] {
			_, err := s.API.ImportSshPublicKey(ctx, &transfer.ImportSshPublicKeyInput{
				ServerId: &s.ServerID, UserName: &s.User, SshPublicKeyBody: &body})
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Close is a no-op (no session to close).
func (s *Server) Close() error { return nil }

func (s *Server) delete(ctx context.Context, id string) error {
	_, err := s.API.DeleteSshPublicKey(ctx, &transfer.DeleteSshPublicKeyInput{
		ServerId: &s.ServerID, UserName: &s.User, SshPublicKeyId: &id})
	if err != nil {
		var nf *types.ResourceNotFoundException
		if errors.As(err, &nf) {
			return nil
		}
		return fmt.Errorf("transfer DeleteSshPublicKey %s: %w", id, err)
	}
	return nil
}
