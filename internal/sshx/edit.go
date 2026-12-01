package sshx

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// AuthorizedKeyLine renders a public key as an authorized_keys line with a comment.
func AuthorizedKeyLine(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// AppendKey returns content with line appended (ensuring a newline separator). If a key with the
// same fingerprint is already present the content is returned unchanged.
func AppendKey(content []byte, pub ssh.PublicKey, comment string) []byte {
	fp := ssh.FingerprintSHA256(pub)
	for _, k := range ParseAuthorizedKeys(content) {
		if k.Valid() && k.Fingerprint == fp {
			return content
		}
	}
	var b bytes.Buffer
	b.Write(content)
	if len(content) > 0 && content[len(content)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString(AuthorizedKeyLine(pub, comment))
	b.WriteByte('\n')
	return b.Bytes()
}

// RemoveKey returns content without any line whose key has the given fingerprint. Every other
// line - other keys, comments, options, even unparseable lines - is preserved byte-for-byte.
func RemoveKey(content []byte, fingerprint string) ([]byte, int) {
	lines := strings.SplitAfter(string(content), "\n")
	var b strings.Builder
	removed := 0
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed)); err == nil &&
				ssh.FingerprintSHA256(pub) == fingerprint {
				removed++
				continue
			}
		}
		b.WriteString(raw)
	}
	return []byte(b.String()), removed
}

// ContainsKey reports whether content authorizes the key with fingerprint.
func ContainsKey(content []byte, fingerprint string) bool {
	for _, k := range ParseAuthorizedKeys(content) {
		if k.Valid() && k.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

// WriteFileAtomic replaces path on the server with content via SFTP: write a temp file in the
// same directory, set mode, then posix-rename it over the target. sshd therefore sees either the
// old file or the new file, never a truncated/partial one - there is no window where the account
// has no valid authorized_keys.
func (c *Client) WriteFileAtomic(path string, content []byte, mode uint32) error {
	s, err := c.SFTP()
	if err != nil {
		return err
	}
	tmp := path + ".keyrot.tmp"
	_ = s.Remove(tmp)
	f, err := s.OpenFile(tmp, osCreateExclWrite)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		_ = s.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = s.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := s.Chmod(tmp, fsMode(mode)); err != nil {
		_ = s.Remove(tmp)
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if err := s.PosixRename(tmp, path); err != nil {
		_ = s.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}

// ReadFile reads a whole (small) remote file over SFTP and returns its content and mode.
func (c *Client) ReadFile(path string) ([]byte, uint32, error) {
	s, err := c.SFTP()
	if err != nil {
		return nil, 0, err
	}
	st, err := s.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("stat %s: %w", path, err)
	}
	f, err := s.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(f); err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", path, err)
	}
	return b.Bytes(), uint32(st.Mode().Perm()), nil
}
