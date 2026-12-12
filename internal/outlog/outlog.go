// Package outlog is our MFT's outbound transfer log: one JSON line per scheduled transfer to a
// vendor, written by the egress (the world's stand-in for our MFT's outbound transfer sites) and
// read by keyrot, which, like any EDT team, may read its own MFT's logs. It is OUR side: it holds
// key fingerprints and outcomes, never key material.
package outlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Transfer is one scheduled transfer to a vendor.
type Transfer struct {
	SimTime     time.Time `json:"sim_time"`
	RealTime    time.Time `json:"real_time"`
	Endpoint    string    `json:"endpoint"` // keyrot's endpoint name (= the vendor's name in the world)
	KeyFile     string    `json:"key_file"` // the key the job loaded through <endpoint>.current
	Fingerprint string    `json:"key_fingerprint"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	ErrorKind   string    `json:"error_kind,omitempty"` // sshx.ErrorKind: AUTH_FAILED, UNREACHABLE, ...
}

// Append writes one record (the file is opened in append mode for every write, so a log emptied
// by the world tooling never grows a hole).
func Append(path string, t Transfer) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

// Read returns every complete record in the log (a missing log is empty). A last line without
// its newline is being written: it is left for the next read.
func Read(path string) ([]Transfer, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads records from r (see Read).
func Parse(r io.Reader) ([]Transfer, error) {
	var out []Transfer
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		line = bytes.Trim(line, "\x00 \r\n\t")
		if len(line) == 0 {
			continue
		}
		var t Transfer
		if err := json.Unmarshal(line, &t); err != nil {
			return out, fmt.Errorf("outbound transfer log: %w", err)
		}
		out = append(out, t)
	}
}
