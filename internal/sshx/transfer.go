package sshx

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
)

const osCreateExclWrite = os.O_WRONLY | os.O_CREATE | os.O_EXCL | os.O_TRUNC

func fsMode(m uint32) fs.FileMode { return fs.FileMode(m) & fs.ModePerm }

// UploadDir is where verification transfers are written (relative to the account's home).
const UploadDir = "upload"

// TransferProof is evidence that a key can actually move a file, not merely authenticate.
type TransferProof struct {
	RemotePath string `json:"remote_path"`
	Bytes      int    `json:"bytes"`
	SHA256     string `json:"sha256"`
}

// VerifyTransfer uploads a random payload, downloads it again, compares SHA-256 checksums and
// deletes it. This is the same thing a nightly EDT job does, so a pass here means "transfers work".
func (c *Client) VerifyTransfer(tag string, size int) (TransferProof, error) {
	s, err := c.SFTP()
	if err != nil {
		return TransferProof{}, err
	}
	if err := s.MkdirAll(UploadDir); err != nil {
		return TransferProof{}, fmt.Errorf("mkdir %s: %w", UploadDir, err)
	}
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		return TransferProof{}, err
	}
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	remote := path.Join(UploadDir, fmt.Sprintf(".keyrot-verify-%s-%x", tag, suffix))
	proof := TransferProof{RemotePath: remote, Bytes: size, SHA256: want}

	f, err := s.OpenFile(remote, osCreateExclWrite)
	if err != nil {
		return proof, fmt.Errorf("upload %s: %w", remote, err)
	}
	if _, err := io.Copy(f, bytes.NewReader(payload)); err != nil {
		f.Close()
		_ = s.Remove(remote)
		return proof, fmt.Errorf("upload %s: %w", remote, err)
	}
	if err := f.Close(); err != nil {
		_ = s.Remove(remote)
		return proof, fmt.Errorf("upload %s: %w", remote, err)
	}
	defer func() { _ = s.Remove(remote) }()

	r, err := s.Open(remote)
	if err != nil {
		return proof, fmt.Errorf("download %s: %w", remote, err)
	}
	h := sha256.New()
	_, err = io.Copy(h, r)
	r.Close()
	if err != nil {
		return proof, fmt.Errorf("download %s: %w", remote, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return proof, fmt.Errorf("checksum mismatch after round trip: sent %s, got %s", want, got)
	}
	if err := s.Remove(remote); err != nil {
		return proof, fmt.Errorf("delete %s: %w", remote, err)
	}
	return proof, nil
}
