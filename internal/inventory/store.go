package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO)
)

// Store is the SQLite-backed key inventory: every key ever observed on every endpoint, with
// first_seen/last_seen so that key age can be tracked even for keys that carry no created= tag.
type Store struct {
	db *sql.DB
}

// ObservedKey is one row of the key inventory.
type ObservedKey struct {
	Endpoint    string
	Account     string
	Fingerprint string
	Type        string
	Bits        int
	Comment     string
	FirstSeen   time.Time
	LastSeen    time.Time
	Present     bool       // was it in authorized_keys at the most recent successful scan?
	RemovedAt   *time.Time // when a scan first noticed it was gone
}

const schema = `
CREATE TABLE IF NOT EXISTS keys (
  endpoint    TEXT NOT NULL,
  account     TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  type        TEXT NOT NULL,
  bits        INTEGER NOT NULL,
  comment     TEXT NOT NULL,
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  present     INTEGER NOT NULL DEFAULT 1,
  removed_at  TEXT,
  PRIMARY KEY (endpoint, account, fingerprint)
);
CREATE TABLE IF NOT EXISTS scans (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint  TEXT NOT NULL,
  at        TEXT NOT NULL,
  ok        INTEGER NOT NULL,
  error     TEXT NOT NULL DEFAULT ''
);
`

// OpenStore opens (creating if needed) the SQLite inventory at path.
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialise writers; scans run concurrently but write here
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return &Store{db: db}, nil
}

// DB is the underlying database, for packages that keep their own tables in the same file
// (telemetry, campaigns): one state file per keyrot installation.
func (s *Store) DB() *sql.DB { return s.db }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// RecordScan stores the outcome of a scan. On success, keys are upserted (first_seen is kept,
// last_seen bumped) and any previously-present key that is now missing is marked removed.
// On failure only the scan row is written: an unreachable host is not evidence keys were removed.
func (s *Store) RecordScan(ctx context.Context, endpoint, account string, at time.Time, keys []ObservedKey, scanErr error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := at.UTC().Format(time.RFC3339)
	errText := ""
	if scanErr != nil {
		errText = scanErr.Error()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO scans(endpoint, at, ok, error) VALUES (?,?,?,?)`,
		endpoint, ts, boolInt(scanErr == nil), errText); err != nil {
		return err
	}
	if scanErr != nil {
		return tx.Commit()
	}

	seen := map[string]bool{}
	for _, k := range keys {
		seen[k.Fingerprint] = true
		_, err := tx.ExecContext(ctx, `
INSERT INTO keys(endpoint, account, fingerprint, type, bits, comment, first_seen, last_seen, present, removed_at)
VALUES (?,?,?,?,?,?,?,?,1,NULL)
ON CONFLICT(endpoint, account, fingerprint) DO UPDATE SET
  type=excluded.type, bits=excluded.bits, comment=excluded.comment,
  last_seen=excluded.last_seen, present=1, removed_at=NULL`,
			endpoint, account, k.Fingerprint, k.Type, k.Bits, k.Comment, ts, ts)
		if err != nil {
			return fmt.Errorf("upsert key: %w", err)
		}
	}

	rows, err := tx.QueryContext(ctx, `SELECT fingerprint FROM keys WHERE endpoint=? AND account=? AND present=1`, endpoint, account)
	if err != nil {
		return err
	}
	var gone []string
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			rows.Close()
			return err
		}
		if !seen[fp] {
			gone = append(gone, fp)
		}
	}
	rows.Close()
	for _, fp := range gone {
		if _, err := tx.ExecContext(ctx, `UPDATE keys SET present=0, removed_at=? WHERE endpoint=? AND account=? AND fingerprint=?`,
			ts, endpoint, account, fp); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Keys returns every key row, present or not, ordered by endpoint.
func (s *Store) Keys(ctx context.Context) ([]ObservedKey, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT endpoint, account, fingerprint, type, bits, comment, first_seen, last_seen, present, removed_at
FROM keys ORDER BY endpoint, account, first_seen, fingerprint`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ObservedKey
	for rows.Next() {
		var k ObservedKey
		var first, last string
		var present int
		var removed sql.NullString
		if err := rows.Scan(&k.Endpoint, &k.Account, &k.Fingerprint, &k.Type, &k.Bits, &k.Comment,
			&first, &last, &present, &removed); err != nil {
			return nil, err
		}
		k.FirstSeen, _ = time.Parse(time.RFC3339, first)
		k.LastSeen, _ = time.Parse(time.RFC3339, last)
		k.Present = present == 1
		if removed.Valid {
			t, _ := time.Parse(time.RFC3339, removed.String)
			k.RemovedAt = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// FirstSeen returns when a key was first observed on an endpoint (zero time if never).
func (s *Store) FirstSeen(ctx context.Context, endpoint, account, fingerprint string) (time.Time, error) {
	var first string
	err := s.db.QueryRowContext(ctx, `SELECT first_seen FROM keys WHERE endpoint=? AND account=? AND fingerprint=?`,
		endpoint, account, fingerprint).Scan(&first)
	if err == sql.ErrNoRows {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, first)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
