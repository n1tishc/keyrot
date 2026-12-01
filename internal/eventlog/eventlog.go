// Package eventlog writes the append-only JSONL audit trail of every state-changing action
// (one JSON object per line), for compliance traceability and for KPI reporting.
package eventlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Result values.
const (
	ResultOK      = "ok"
	ResultFailed  = "failed"
	ResultSkipped = "skipped"
	ResultInfo    = "info"
)

// Event is one audit log line.
type Event struct {
	Timestamp      time.Time         `json:"ts"`
	RunID          string            `json:"run_id,omitempty"`
	Host           string            `json:"host"`
	Account        string            `json:"account,omitempty"`
	Action         string            `json:"action"`
	OldFingerprint string            `json:"old_fingerprint,omitempty"`
	NewFingerprint string            `json:"new_fingerprint,omitempty"`
	Result         string            `json:"result"`
	Error          string            `json:"error,omitempty"`
	ErrorKind      string            `json:"error_kind,omitempty"`
	DurationMS     int64             `json:"duration_ms,omitempty"`
	Details        map[string]string `json:"details,omitempty"`
}

// Logger appends events to a JSONL file. Safe for concurrent use.
type Logger struct {
	mu   sync.Mutex
	f    *os.File
	now  func() time.Time
	path string
}

// Open opens (creating 0600 if needed) the audit log for appending.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{f: f, now: time.Now, path: path}, nil
}

// Path returns the log file path.
func (l *Logger) Path() string { return l.path }

// Log appends one event and fsyncs, so the trail survives a crash mid-rotation.
func (l *Logger) Log(e Event) error {
	if l == nil {
		return nil
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = l.now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return l.f.Sync()
}

// Close closes the file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	return l.f.Close()
}

// ReadAll parses a JSONL audit log. Malformed lines are skipped and counted.
func ReadAll(path string) ([]Event, int, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	return Decode(f)
}

// Decode parses JSONL events from r.
func Decode(r io.Reader) ([]Event, int, error) {
	var out []Event
	bad := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			bad++
			continue
		}
		out = append(out, e)
	}
	return out, bad, sc.Err()
}
