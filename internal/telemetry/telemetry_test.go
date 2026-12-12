package telemetry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// world: a clock at x1440 started at real r0 = sim s0, and a log file.
type world struct {
	t     *testing.T
	db    *DB
	log   string
	clock *simclock.Clock
	real  time.Time // current real time
}

var (
	r0 = time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	s0 = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
)

func newWorld(t *testing.T) *world {
	t.Helper()
	store, err := inventory.OpenStore(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	db, err := Open(store.DB())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, db: db, log: filepath.Join(t.TempDir(), "sftpgo.log"), real: r0}
	w.clock = (&simclock.Clock{RealEpoch: r0, SimEpoch: s0, Scale: 1440}).WithRealNow(func() time.Time { return w.real })
	return w
}

// at moves the world to a sim time.
func (w *world) at(sim time.Time) { w.real = w.clock.ToReal(sim) }

// login appends a key login at a sim time, as SFTPGo writes it (real time, no zone).
func (w *world) login(sim time.Time, user, fp, ip string) {
	w.t.Helper()
	line := fmt.Sprintf(`{"level":"info","time":%q,"sender":"login","ip":%q,"username":%q,"method":"publickey: %s:c (ssh-ed25519)","protocol":"SSH"}`+"\n",
		w.clock.ToReal(sim).Format("2006-01-02T15:04:05.000"), ip, user, fp)
	w.appendRaw(line)
}

func (w *world) appendRaw(s string) {
	f, err := os.OpenFile(w.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) ingest() IngestResult {
	w.t.Helper()
	r, err := w.db.Ingest(context.Background(), "gw", w.log, w.clock)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) judge(account, fp string, floor time.Duration) (Verdict, string) {
	w.t.Helper()
	ctx := context.Background()
	u, seen, err := w.db.Use(ctx, "gw", account, fp)
	if err != nil {
		w.t.Fatal(err)
	}
	cov, err := w.db.Coverage(ctx, "gw")
	if err != nil {
		w.t.Fatal(err)
	}
	return Judge(u, seen, cov, w.clock.Now(), floor)
}

const day = 24 * time.Hour

// Delta's forgotten weekly batch server: seen once at the start, then silent for 7 sim days.
// Under no circumstances may its key be judged unused before it runs again.
func TestWeeklyBatchKeyIsNeverUnusedWithinItsWeek(t *testing.T) {
	w := newWorld(t)
	w.login(s0.Add(time.Minute), "delta", "SHA256:legacy", "172.30.0.23")
	for h := 1; h < 7*24; h += 3 {
		w.at(s0.Add(time.Duration(h) * time.Hour))
		w.ingest()
		if v, why := w.judge("delta", "SHA256:legacy", 8*day); v == Unused {
			t.Fatalf("hour %d: weekly key judged unused (%s)", h, why)
		}
	}
	// The second run gives it a rhythm: from now on it needs 3 x 7 days of silence.
	w.login(s0.Add(7*day), "delta", "SHA256:legacy", "172.30.0.23")
	w.at(s0.Add(7*day + time.Hour))
	w.ingest()
	u, _, _ := w.db.Use(context.Background(), "gw", "delta", "SHA256:legacy")
	if u.Logins != 2 || u.MaxGap < 6*day || QuietWindow(u, 8*day) < 20*day {
		t.Fatalf("rhythm not learned: %+v window %v", u, QuietWindow(u, 8*day))
	}
	w.at(s0.Add(16 * day))
	w.ingest()
	if v, _ := w.judge("delta", "SHA256:legacy", 8*day); v != InUse {
		t.Fatalf("9 days after a weekly key's last use: %s, want IN_USE (its window is 21 days)", v)
	}
	w.at(s0.Add(29 * day))
	w.ingest()
	if v, why := w.judge("delta", "SHA256:legacy", 8*day); v != Unused {
		t.Fatalf("22 days silent with 29 days of coverage: %s (%s)", v, why)
	}
}

func TestUnusedNeedsCoverage(t *testing.T) {
	w := newWorld(t)
	w.at(s0.Add(3 * day))
	if v, _ := w.judge("cobalt", "SHA256:old", 2*day); v != Unknown {
		t.Fatalf("no log read yet: %s", v)
	}
	w.login(s0.Add(3*day), "cobalt", "SHA256:new", "172.30.0.22")
	w.ingest()
	// The log's first line is 3 days into the world: absence before that is not known.
	w.at(s0.Add(4 * day))
	w.ingest()
	if v, why := w.judge("cobalt", "SHA256:old", 2*day); v != Unknown {
		t.Fatalf("1 day of coverage, 2 day window: %s (%s)", v, why)
	}
	w.at(s0.Add(6 * day))
	w.ingest()
	if v, _ := w.judge("cobalt", "SHA256:old", 2*day); v != Unused {
		t.Fatalf("3 days of coverage: %s", v)
	}
	// Telemetry that stops being read is not evidence.
	w.at(s0.Add(9 * day))
	if v, why := w.judge("cobalt", "SHA256:old", 2*day); v != Unknown {
		t.Fatalf("stale read: %s (%s)", v, why)
	}
}

func TestTruncatedLogRestartsCoverage(t *testing.T) {
	w := newWorld(t)
	w.login(s0, "fjord", "SHA256:a", "172.30.0.25")
	w.at(s0.Add(5 * day))
	w.login(s0.Add(5*day), "fjord", "SHA256:b", "172.30.0.25")
	w.ingest()
	// Rotated: the file is replaced by a fresh one, which grows past the old offset before the
	// next read - size alone would miss it, the first-line hash does not.
	if err := os.Remove(w.log); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		w.login(s0.Add(8*day+time.Duration(i)*time.Minute), "cobalt", "SHA256:x", "172.30.0.22")
	}
	w.at(s0.Add(9 * day))
	if r := w.ingest(); !r.Reset {
		t.Fatal("replaced log not detected")
	}
	cov, _ := w.db.Coverage(context.Background(), "gw")
	if !cov.Start.Equal(s0.Add(8 * day)) {
		t.Fatalf("coverage start %v, want the new file's first line", cov.Start)
	}
	// fjord's "a" was last seen on day 0; with coverage only from day 8 a 3-day window is
	// covered, but the 5-day one is not.
	if v, _ := w.judge("fjord", "SHA256:a", 5*day); v != Unknown {
		t.Fatalf("window reaching before the cut: %s", v)
	}
	// Truncated in place (`: > file`, as world.sh seed does).
	if err := os.Truncate(w.log, 0); err != nil {
		t.Fatal(err)
	}
	w.at(s0.Add(10 * day))
	if r := w.ingest(); !r.Reset {
		t.Fatal("truncation not detected")
	}
}

func TestAccountsAreNotMixed(t *testing.T) {
	w := newWorld(t)
	// fjord and fjord_test share one key: a login to fjord_test is no use of fjord's key.
	w.login(s0, "fjord_test", "SHA256:shared", "172.30.0.25")
	w.at(s0.Add(day))
	w.ingest()
	if _, seen, _ := w.db.Use(context.Background(), "gw", "fjord", "SHA256:shared"); seen {
		t.Fatal("fjord_test's login counted for fjord")
	}
}

func TestPartialLineAndOldWorldLines(t *testing.T) {
	w := newWorld(t)
	// A line from before this world's clock started (a previous run): ignored.
	w.appendRaw(fmt.Sprintf(`{"level":"info","time":%q,"sender":"login","ip":"1.1.1.1","username":"cobalt","method":"publickey: SHA256:prev:c (ssh-ed25519)"}`+"\n",
		r0.Add(-time.Hour).Format("2006-01-02T15:04:05.000")))
	w.login(s0.Add(time.Hour), "cobalt", "SHA256:k", "172.30.0.22")
	w.appendRaw(`{"level":"info","time":"2026-12-12T08:00:10.000","sender":"login","ip":"172.30.0.22","username":"cobalt","method":"publickey: SHA256:k:c (ssh-`)
	w.at(s0.Add(2 * time.Hour))
	if r := w.ingest(); r.Logins != 1 {
		t.Fatalf("logins %d, want 1 (old-world line skipped, half line left)", r.Logins)
	}
	w.appendRaw("ed25519)\"}\n")
	if r := w.ingest(); r.Logins != 1 {
		t.Fatalf("completed line: %d", r.Logins)
	}
	u, _, _ := w.db.Use(context.Background(), "gw", "cobalt", "SHA256:k")
	if u.Logins != 2 {
		t.Fatalf("logins %d", u.Logins)
	}
	if _, seen, _ := w.db.Use(context.Background(), "gw", "cobalt", "SHA256:prev"); seen {
		t.Fatal("previous world's login recorded")
	}
	cov, _ := w.db.Coverage(context.Background(), "gw")
	if !cov.Start.Equal(s0) {
		t.Fatalf("coverage %v, want the world start (the file predates it)", cov.Start)
	}
}

// Silence is counted only up to the last read of the log: unread time proves nothing.
func TestSilenceEndsAtTheLastRead(t *testing.T) {
	u := KeyUse{Logins: 1, LastUsed: s0}
	cov := Coverage{Start: s0.Add(-30 * day), To: s0.Add(8*day - 30*time.Minute), Known: true}
	// At now the key has been silent 8 days, but the log was read only up to 30 minutes ago.
	if v, why := Judge(u, true, cov, s0.Add(8*day), 8*day); v == Unused {
		t.Fatalf("counted 30 unread minutes as silence: %s", why)
	}
	cov.To = s0.Add(8 * day)
	if v, _ := Judge(u, true, cov, s0.Add(8*day), 8*day); v != Unused {
		t.Fatalf("with the log read up to now: %s", v)
	}
}

// TestCopytruncateHole: the log is emptied while the gateway still holds it open without
// O_APPEND (logrotate copytruncate; world.sh seed once did this). The gateway keeps writing at its
// old offset, so the file restarts with a hole of NULs and then new lines, and is never smaller
// than what we read. The reset must be seen, and the new lines read, not one giant junk line.
func TestCopytruncateHole(t *testing.T) {
	w := newWorld(t)
	for i := 0; i < 50; i++ {
		w.login(s0.Add(time.Duration(i)*time.Hour), "cobalt", "SHA256:old", "172.30.0.22")
	}
	w.at(s0.Add(3 * day))
	w.ingest()
	st, err := os.Stat(w.log)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(w.log, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(w.log, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`{"level":"info","time":%q,"sender":"login","ip":"172.30.0.22","username":"cobalt","method":"publickey: SHA256:new:c (ssh-ed25519)","protocol":"SSH"}`+"\n",
		w.clock.ToReal(s0.Add(4*day)).Format("2006-01-02T15:04:05.000"))
	if _, err := f.WriteAt([]byte(line+line), st.Size()); err != nil { // the writer's old offset
		t.Fatal(err)
	}
	f.Close()
	w.at(s0.Add(5 * day))
	r := w.ingest()
	if !r.Reset || r.Logins != 2 {
		t.Fatalf("after the hole: %+v (want a reset and 2 logins)", r)
	}
	cov, _ := w.db.Coverage(context.Background(), "gw")
	if !cov.Start.Equal(s0.Add(4 * day)) {
		t.Fatalf("coverage start %v, want the first line after the hole", cov.Start)
	}
	if r := w.ingest(); r.Reset {
		t.Fatal("the same holed file read twice must not look like a new reset")
	}
}
