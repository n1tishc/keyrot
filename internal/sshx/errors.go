package sshx

import (
	"context"
	"errors"
	"net"
	"os"
	"path"
	"syscall"
)

// Error kinds used in findings, audit log entries and reports.
const (
	KindAuthFailed  = "AUTH_FAILED"
	KindUnreachable = "UNREACHABLE"
	KindTimeout     = "TIMEOUT"
	KindError       = "ERROR"
	// KindInsecurePermissions: ~/.ssh or authorized_keys is group/world-writable (StrictModes).
	KindInsecurePermissions = "INSECURE_PERMISSIONS"
)

// ErrInsecurePermissions is returned when sshd StrictModes would reject key auth for an account.
var ErrInsecurePermissions = errors.New("insecure permissions")

// ErrorKind classifies a connection/operation error for operators.
func ErrorKind(err error) string {
	if err == nil {
		return ""
	}
	var hk *HostKeyError
	switch {
	case errors.As(err, &hk):
		return string(hk.Kind)
	case errors.Is(err, ErrAuthFailed):
		return KindAuthFailed
	case errors.Is(err, ErrInsecurePermissions):
		return KindInsecurePermissions
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return KindTimeout
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return KindUnreachable
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return KindTimeout
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return KindUnreachable
	}
	return KindError
}

// StrictModesPaths returns the paths whose modes sshd's StrictModes checks for key auth, in
// the order sshd walks them: the authorized_keys file, ~/.ssh, and the home directory.
func (c *Client) StrictModesPaths() (home string, paths []string, err error) {
	s, err := c.SFTP()
	if err != nil {
		return "", nil, err
	}
	home, err = s.RealPath(".")
	if err != nil {
		return "", nil, err
	}
	return home, []string{path.Join(home, AuthorizedKeysPath), path.Join(home, ".ssh"), home}, nil
}
