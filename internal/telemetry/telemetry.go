// Package telemetry keeps, durably, what a gateway's log says about every partner key: which
// account used which key, first and last use, how often, the longest gap between uses, and since
// when the log has been read without a hole (coverage).
//
// It exists to answer one safety question before a key is removed: is this key PROVABLY unused?
// "Not in the log" is only evidence of absence for the stretch of time the log is known to cover,
// and only for a stretch longer than the key's own rhythm (a weekly batch job is silent for six
// days out of seven). When the evidence is short, the answer is Unknown, and Unknown never
// removes a key.
package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
)

const schema = `
CREATE TABLE IF NOT EXISTS telemetry_cursor (
  gateway        TEXT PRIMARY KEY,
  path           TEXT NOT NULL,
  offset         INTEGER NOT NULL,
  head           TEXT NOT NULL,   -- sha256 of the file's first line: a new file means a new start
  coverage_start TEXT,            -- sim time from which every login is known
  covered_to     TEXT,            -- sim time of the last complete read
  resets         INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS key_use (
  gateway     TEXT NOT NULL,
  account     TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  key_type    TEXT NOT NULL,
  comment     TEXT NOT NULL,
  first_used  TEXT NOT NULL,
  last_used   TEXT NOT NULL,
  logins      INTEGER NOT NULL,
  max_gap_s   INTEGER NOT NULL,   -- longest silence between two uses: the key's rhythm
  last_ip     TEXT NOT NULL,
  PRIMARY KEY (gateway, account, fingerprint)
);`

// DB is the telemetry store (tables in keyrot's state database).
type DB struct{ db *sql.DB }

// Open creates the tables if needed.
func Open(db *sql.DB) (*DB, error) {
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("telemetry schema: %w", err)
	}
	return &DB{db: db}, nil
}

// IngestResult says what one read of the log did.
type IngestResult struct {
	Logins int  // key logins recorded
	Reset  bool // the file was truncated or replaced: coverage restarted
}

// Ingest reads the log lines added since the last read and records every key login, on sim time
// (the gateway's own timestamps are real time). In a simulated world, lines from before the
// world's clock started are skipped: they belong to a previous run. A half-written last line is left for the next read.
func (d *DB) Ingest(ctx context.Context, gateway, path string, clock *simclock.Clock) (IngestResult, error) {
	var res IngestResult
	readAt := clock.Now() // before reading: a line written after this is not claimed as covered
	cur, found, err := d.cursor(ctx, gateway)
	if err != nil {
		return res, err
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return res, nil // no log yet: no coverage
	}
	if err != nil {
		return res, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return res, err
	}
	head, firstLine, err := readHead(f)
	if err != nil {
		return res, err
	}
	if found && (st.Size() < cur.offset || (cur.head != "" && head != cur.head)) {
		// Truncated or rotated: whatever was written between our last read and the cut is gone,
		// so nothing before the new file's first line is known any more.
		cur = cursor{resets: cur.resets + 1}
		res.Reset = true
	}
	if cur.head == "" && head != "" {
		cur.head = head
		// Coverage starts at the file's first line, and in a simulated world never before the
		// world's own start.
		start := readAt
		if t, ok := lineTime(firstLine); ok {
			start = clock.ToSim(t)
		}
		if clock.Simulated() && start.Before(clock.SimEpoch) {
			start = clock.SimEpoch
		}
		cur.coverageStart = &start
	}
	if _, err := f.Seek(cur.offset, io.SeekStart); err != nil {
		return res, err
	}
	chunk, err := io.ReadAll(f)
	if err != nil {
		return res, err
	}
	complete := bytes.LastIndexByte(chunk, '\n') + 1
	logins, err := sftpgo.ParseLogins(bytes.NewReader(chunk[:complete]))
	if err != nil {
		return res, err
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	for _, l := range logins {
		if l.Fingerprint == "" || (clock.Simulated() && l.Time.Before(clock.RealEpoch)) {
			continue
		}
		if err := recordUse(ctx, tx, gateway, l, clock.ToSim(l.Time)); err != nil {
			return res, err
		}
		res.Logins++
	}
	cur.offset += int64(complete)
	if cur.head != "" {
		cur.coveredTo = &readAt
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry_cursor (gateway, path, offset, head, coverage_start, covered_to, resets)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (gateway) DO UPDATE SET path=excluded.path, offset=excluded.offset, head=excluded.head,
		  coverage_start=excluded.coverage_start, covered_to=excluded.covered_to, resets=excluded.resets`,
		gateway, path, cur.offset, cur.head, ts(cur.coverageStart), ts(cur.coveredTo), cur.resets); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

func recordUse(ctx context.Context, tx *sql.Tx, gateway string, l sftpgo.Login, at time.Time) error {
	var last string
	var gap int64
	err := tx.QueryRowContext(ctx, `SELECT last_used, max_gap_s FROM key_use WHERE gateway=? AND account=? AND fingerprint=?`,
		gateway, l.Username, l.Fingerprint).Scan(&last, &gap)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `INSERT INTO key_use VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?)`,
			gateway, l.Username, l.Fingerprint, l.KeyType, l.KeyComment, at.Format(time.RFC3339Nano), at.Format(time.RFC3339Nano), l.IP)
		return err
	}
	if err != nil {
		return err
	}
	prev, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return err
	}
	if g := int64(at.Sub(prev) / time.Second); g > gap {
		gap = g
	}
	if at.Before(prev) {
		at = prev
	}
	_, err = tx.ExecContext(ctx, `UPDATE key_use SET last_used=?, logins=logins+1, max_gap_s=?, last_ip=?
		WHERE gateway=? AND account=? AND fingerprint=?`,
		at.Format(time.RFC3339Nano), gap, l.IP, gateway, l.Username, l.Fingerprint)
	return err
}

type cursor struct {
	offset                   int64
	head                     string
	coverageStart, coveredTo *time.Time
	resets                   int
}

func (d *DB) cursor(ctx context.Context, gateway string) (cursor, bool, error) {
	var c cursor
	var start, to sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT offset, head, coverage_start, covered_to, resets FROM telemetry_cursor WHERE gateway=?`, gateway).
		Scan(&c.offset, &c.head, &start, &to, &c.resets)
	if errors.Is(err, sql.ErrNoRows) {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	c.coverageStart, c.coveredTo = parseNull(start), parseNull(to)
	return c, true, nil
}

// readHead hashes the file's first complete line ("" while there is none) and returns it.
// Leading NULs (the hole a copytruncate leaves) are skipped: the first line is the first real one.
func readHead(f *os.File) (string, []byte, error) {
	br := bufio.NewReaderSize(io.NewSectionReader(f, 0, 1<<62), 64*1024)
	for {
		b, err := br.ReadByte()
		if errors.Is(err, io.EOF) {
			return "", nil, nil
		}
		if err != nil {
			return "", nil, err
		}
		if b != 0 {
			_ = br.UnreadByte()
			break
		}
	}
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", nil, err
	}
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return "", nil, nil
	}
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:]), line, nil
}

func lineTime(line []byte) (time.Time, bool) {
	var l struct {
		Time string `json:"time"`
	}
	if json.Unmarshal(line, &l) != nil {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05.000", l.Time)
	return t.UTC(), err == nil
}

// Coverage is the stretch of sim time during which every login on a gateway is known.
type Coverage struct {
	Start, To time.Time
	Known     bool // false: the log was never read, or never had a complete line
	Resets    int  // times the log was found truncated or replaced
}

// Coverage returns the gateway's telemetry coverage.
func (d *DB) Coverage(ctx context.Context, gateway string) (Coverage, error) {
	c, found, err := d.cursor(ctx, gateway)
	if err != nil || !found || c.coverageStart == nil || c.coveredTo == nil {
		return Coverage{}, err
	}
	return Coverage{Start: *c.coverageStart, To: *c.coveredTo, Known: true, Resets: c.resets}, nil
}

// KeyUse is what the log has shown about one key on one account (never across accounts: two
// accounts can share a key, and one's logins say nothing about the other).
type KeyUse struct {
	Account, Fingerprint string
	FirstUsed, LastUsed  time.Time
	Logins               int
	MaxGap               time.Duration
	LastIP               string
}

// Use returns the key's usage; ok is false when the log has never shown it.
func (d *DB) Use(ctx context.Context, gateway, account, fingerprint string) (KeyUse, bool, error) {
	u := KeyUse{Account: account, Fingerprint: fingerprint}
	var first, last string
	var gap int64
	err := d.db.QueryRowContext(ctx, `SELECT first_used, last_used, logins, max_gap_s, last_ip FROM key_use
		WHERE gateway=? AND account=? AND fingerprint=?`, gateway, account, fingerprint).Scan(&first, &last, &u.Logins, &gap, &u.LastIP)
	if errors.Is(err, sql.ErrNoRows) {
		return u, false, nil
	}
	if err != nil {
		return u, false, err
	}
	u.FirstUsed, _ = time.Parse(time.RFC3339Nano, first)
	u.LastUsed, _ = time.Parse(time.RFC3339Nano, last)
	u.MaxGap = time.Duration(gap) * time.Second
	return u, true, nil
}

// Verdict on whether a key is still in use.
type Verdict string

const (
	InUse   Verdict = "IN_USE"
	Unused  Verdict = "UNUSED"  // provably: unseen for the whole quiet window, all of it covered
	Unknown Verdict = "UNKNOWN" // not enough evidence either way: never a reason to remove a key
)

// MaxStale is how old the last complete read of the log may be when judging. Callers ingest
// right before they judge; anything older means the log is not being read.
const MaxStale = time.Hour

// QuietWindow is how long a key must go unseen to count as unused: the configured floor, or
// three times the longest silence the key has shown between two uses, whichever is longer. A key
// seen only once has no rhythm yet; the floor alone must then be longer than any partner's
// schedule (the world's weekly batch job needs a floor above 7 days).
func QuietWindow(u KeyUse, floor time.Duration) time.Duration {
	if u.Logins >= 2 && 3*u.MaxGap > floor {
		return 3 * u.MaxGap
	}
	return floor
}

// Judge decides whether a key is in use at now, with a reason a person can check. Silence is
// measured up to the last complete read of the log, not up to now: time the log has not been
// read yet is not evidence of anything.
func Judge(u KeyUse, seen bool, cov Coverage, now time.Time, floor time.Duration) (Verdict, string) {
	w := QuietWindow(u, floor)
	asOf := now
	if cov.Known && cov.To.Before(asOf) {
		asOf = cov.To
	}
	if seen && asOf.Sub(u.LastUsed) < w {
		return InUse, fmt.Sprintf("last used %s from %s (%d logins; quiet window %s)",
			u.LastUsed.Format("2006-01-02 15:04"), u.LastIP, u.Logins, days(w))
	}
	switch {
	case !cov.Known:
		return Unknown, "no telemetry: the gateway log has not been read"
	case now.Sub(cov.To) > MaxStale:
		return Unknown, fmt.Sprintf("telemetry is stale: the log was last read %s", cov.To.Format("2006-01-02 15:04"))
	case cov.Start.After(asOf.Add(-w)):
		return Unknown, fmt.Sprintf("the log covers only since %s; proving the key unused needs %s of coverage",
			cov.Start.Format("2006-01-02 15:04"), days(w))
	}
	if !seen {
		return Unused, fmt.Sprintf("never seen in %s of complete log coverage", days(asOf.Sub(cov.Start)))
	}
	return Unused, fmt.Sprintf("last used %s, unseen for %s (quiet window %s, fully covered)",
		u.LastUsed.Format("2006-01-02 15:04"), days(asOf.Sub(u.LastUsed)), days(w))
}

func days(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%.1f days", d.Hours()/24)
	}
	return d.Round(time.Minute).String()
}

func ts(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseNull(s sql.NullString) *time.Time {
	if !s.Valid {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}
