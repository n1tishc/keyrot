package sftpgo

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"time"
)

// Login is one successful login recorded in the gateway's log.
type Login struct {
	Time        time.Time
	Username    string
	IP          string
	Protocol    string
	Fingerprint string // SHA256:... of the public key that authenticated ("" for non-key logins)
	KeyComment  string
	KeyType     string
}

// SFTPGo writes one JSON object per line. A key login looks like:
//
//	{"level":"info","time":"2026-12-12T07:30:56.426","sender":"login","ip":"172.17.0.1",
//	 "username":"partner1","method":"publickey: SHA256:7bhP…:partner-old (ssh-ed25519)", ...}
//
// (verified against SFTPGo 2.8.0). The time has no zone; SFTPGo logs UTC unless configured
// otherwise, and the world runs it with TZ unset.
var methodRe = regexp.MustCompile(`^publickey: (SHA256:[A-Za-z0-9+/=]+):(.*) \(([^()]+)\)$`)

type logLine struct {
	Level    string `json:"level"`
	Time     string `json:"time"`
	Sender   string `json:"sender"`
	IP       string `json:"ip"`
	Username string `json:"username"`
	Method   string `json:"method"`
	Protocol string `json:"protocol"`
}

// ParseLogins reads SFTPGo JSON log lines and returns the successful logins, in log order.
// Lines that are not login records (or not JSON) are skipped.
func ParseLogins(r io.Reader) ([]Login, error) {
	var out []Login
	sc := LogLines(r)
	for sc.Scan() {
		var l logLine
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Sender != "login" || l.Username == "" {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05.000", l.Time)
		if err != nil {
			continue
		}
		lg := Login{Time: t.UTC(), Username: l.Username, IP: l.IP, Protocol: l.Protocol}
		if m := methodRe.FindStringSubmatch(l.Method); m != nil {
			lg.Fingerprint, lg.KeyComment, lg.KeyType = m[1], m[2], m[3]
		}
		out = append(out, lg)
	}
	return out, sc.Err()
}

// maxLogLine is longer than any real log record; a longer "line" is junk and is skipped.
const maxLogLine = 1 << 20

// LogLines splits a log into lines the way a log reader must survive real files:
//   - Runs of NUL bytes are skipped. `logrotate copytruncate` (or anyone emptying a log the
//     writer still has open without O_APPEND) leaves the writer at its old offset, so the file
//     restarts with a hole of NULs as long as the old content, followed by the new lines.
//   - A line longer than 1 MiB is dropped, not fatal: one bad line must not blind the whole read.
func LogLines(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 2*maxLogLine)
	discarding := false // inside an over-long line: drop until its newline
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if !discarding {
			if n := len(data) - len(bytes.TrimLeft(data, "\x00")); n > 0 {
				return n, nil, nil
			}
		}
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			if discarding {
				discarding = false
				return i + 1, nil, nil
			}
			return i + 1, bytes.TrimRight(data[:i], "\r"), nil
		}
		if len(data) > maxLogLine {
			discarding = true
			return len(data), nil, nil
		}
		if atEOF && len(data) > 0 && !discarding {
			return len(data), data, nil
		}
		if atEOF {
			return len(data), nil, nil
		}
		return 0, nil, nil
	})
	return sc
}

// ReadLogins parses a log file. A missing file is not an error: it means no telemetry yet.
func ReadLogins(path string) ([]Login, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseLogins(f)
}

// Usage is what the logs say about one key on one account.
type Usage struct {
	LastUsed time.Time
	Logins   int
}

// KeyUsage indexes logins by account and key fingerprint.
func KeyUsage(logins []Login) map[string]map[string]Usage {
	out := map[string]map[string]Usage{}
	for _, l := range logins {
		if l.Fingerprint == "" {
			continue
		}
		m := out[l.Username]
		if m == nil {
			m = map[string]Usage{}
			out[l.Username] = m
		}
		u := m[l.Fingerprint]
		u.Logins++
		if l.Time.After(u.LastUsed) {
			u.LastUsed = l.Time
		}
		m[l.Fingerprint] = u
	}
	return out
}
