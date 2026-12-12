package campaign

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// fakeGW is an in-memory gateway admin API.
type fakeGW struct {
	mu    sync.Mutex
	keys  map[string][]string
	reg   map[string]map[string]sftpgo.KeyRecord
	adds  int
	hosts []sftpgo.DefenderHost
}

func (f *fakeGW) user(name string) sftpgo.User {
	reg := map[string]any{"keyrot": map[string]any{"keys": f.reg[name]}}
	b, _ := json.Marshal(reg)
	return sftpgo.User{Username: name, Status: 1, PublicKeys: slices.Clone(f.keys[name]), AdditionalInfo: string(b), AllowedIP: []string{"172.30.0.22/32"}}
}

func (f *fakeGW) ListUsers(context.Context) ([]sftpgo.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sftpgo.User
	for n := range f.keys {
		out = append(out, f.user(n))
	}
	return out, nil
}

func (f *fakeGW) GetUser(_ context.Context, n string) (sftpgo.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.user(n), nil
}

func (f *fakeGW) AddKey(_ context.Context, n, line string, rec sftpgo.KeyRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fpNew, _ := fingerprint(line)
	for _, l := range f.keys[n] {
		if fp, _ := fingerprint(l); fp == fpNew {
			return nil
		}
	}
	f.adds++
	f.keys[n] = append(f.keys[n], line)
	if f.reg[n] == nil {
		f.reg[n] = map[string]sftpgo.KeyRecord{}
	}
	f.reg[n][fpNew] = rec
	return nil
}

func (f *fakeGW) RemoveKey(_ context.Context, n, fp string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[n] = slices.DeleteFunc(f.keys[n], func(l string) bool { x, _ := fingerprint(l); return x == fp })
	return nil
}

func (f *fakeGW) DefenderHosts(context.Context) ([]sftpgo.DefenderHost, error) { return f.hosts, nil }

type rig struct {
	t      *testing.T
	db     *inventory.Store
	gw     *fakeGW
	desk   *desk.Client
	clock  *simclock.Clock
	real   time.Time
	target Target
}

func newRig(t *testing.T) *rig {
	t.Helper()
	store, err := inventory.OpenStore(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	r := &rig{t: t, db: store, real: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		gw: &fakeGW{keys: map[string][]string{"cobalt": {edKey(t, "cobalt-mft01")}, "fjord": {edKey(t, "fjord-prod")}}, reg: map[string]map[string]sftpgo.KeyRecord{}}}
	r.clock = (&simclock.Clock{RealEpoch: r.real, SimEpoch: t0, Scale: 1440}).WithRealNow(func() time.Time { return r.real })
	ds, err := desk.NewServer(filepath.Join(t.TempDir(), "desk.json"), r.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ds.Handler())
	t.Cleanup(srv.Close)
	r.desk = desk.NewClient(srv.URL, desk.UserEDT)
	r.target = Target{Name: "gw", API: r.gw, Desk: r.desk, Policy: func(string) Policy { return policy() },
		Partner: func(a string) (string, bool) { return strings.ToUpper(a), a == "cobalt" || a == "fjord" }}
	return r
}

func (r *rig) engine(clock *simclock.Clock) (*Engine, error) {
	return NewEngine(context.Background(), r.db.DB(), clock, []Target{r.target}, nil)
}

func (r *rig) mustEngine() *Engine {
	r.t.Helper()
	e, err := r.engine(r.clock)
	if err != nil {
		r.t.Fatal(err)
	}
	return e
}

func TestEngineTicketConversationIsIdempotent(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e := r.mustEngine()
	rs, err := e.Start(ctx, "gw", []string{"cobalt"}, map[string]string{"cobalt": "KEY_TOO_OLD"})
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	partner := desk.NewClient(r.desk.BaseURL, desk.PartnerUser("cobalt"))
	newKey := edKey(t, "cobalt-2026")
	if _, err := partner.Comment(ctx, rs[0].TicketID, desk.NewComment{Action: desk.ActionPublicKey, PublicKey: newKey}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := e.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	tk, _ := r.desk.Get(ctx, rs[0].TicketID)
	if n := countActions(tk, desk.ActionKeyInstalled); n != 1 || r.gw.adds != 1 {
		t.Fatalf("key_installed x%d, AddKey x%d", n, r.gw.adds)
	}
	if rec := r.gw.reg["cobalt"][fp(t, newKey)]; rec.Ref != rs[0].ID || !rec.Added.Equal(r.clock.Now()) {
		t.Fatalf("registry %+v: want ref %s at sim now", rec, rs[0].ID)
	}
	// A second start for the same account: refused, no second ticket.
	again, _ := e.Start(ctx, "gw", []string{"cobalt"}, nil)
	all, _ := r.desk.List(ctx, desk.Filter{Account: "cobalt"})
	if len(again) != 0 || len(all) != 1 {
		t.Fatalf("second start: %d rotations, %d tickets", len(again), len(all))
	}
}

func TestEngineStartAdoptsTicketAfterCrash(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	tk, err := r.desk.Create(ctx, desk.NewTicket{Account: "cobalt", Kind: desk.KindKeyRotation, Ref: "ROT-cobalt-20261213-0900", Subject: "x", Action: desk.ActionRequestKey})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := r.mustEngine().Start(ctx, "gw", []string{"cobalt"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := r.desk.List(ctx, desk.Filter{Account: "cobalt"})
	if rs[0].TicketID != tk.ID || rs[0].ID != tk.Ref || len(all) != 1 {
		t.Fatalf("did not adopt %s: %+v (%d tickets)", tk.ID, rs[0], len(all))
	}
}

func TestEngineRefusesRotationsFromAnotherWorld(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.mustEngine().Start(ctx, "gw", []string{"cobalt"}, nil); err != nil {
		t.Fatal(err)
	}
	reset := &simclock.Clock{RealEpoch: r.real.Add(time.Hour), SimEpoch: t0, Scale: 1440}
	if _, err := r.engine(reset); err == nil || !strings.Contains(err.Error(), "clock changed") {
		t.Fatalf("a reset world was accepted: %v", err)
	}
	if _, err := r.engine(r.clock); err != nil {
		t.Fatalf("same world refused: %v", err)
	}
}

func TestEngineRefusesATicketThatIsNotItsOwn(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e := r.mustEngine()
	rs, _ := e.Start(ctx, "gw", []string{"cobalt"}, nil)
	// The desk was reset: the same ticket number now belongs to another partner.
	ds, _ := desk.NewServer(filepath.Join(t.TempDir(), "desk2.json"), r.clock.Now)
	srv := httptest.NewServer(ds.Handler())
	defer srv.Close()
	other := desk.NewClient(srv.URL, desk.UserEDT)
	if _, err := other.Create(ctx, desk.NewTicket{Account: "fjord", Kind: desk.KindKeyRotation, Subject: "x"}); err != nil {
		t.Fatal(err)
	}
	r.target.Desk = other
	e2 := r.mustEngine()
	err := e2.Reconcile(ctx)
	if err == nil || !strings.Contains(err.Error(), "not this rotation's") {
		t.Fatalf("acted on someone else's ticket %s: %v", rs[0].TicketID, err)
	}
	tk, _ := other.Get(ctx, rs[0].TicketID)
	if len(tk.Comments) != 0 {
		t.Fatal("commented on the other partner's ticket")
	}
}

func TestEngineLeaseIsExclusive(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a, b := r.mustEngine(), r.mustEngine()
	b.holder = "other-host/1"
	if err := a.Lease(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := a.Lease(ctx, time.Minute); err != nil {
		t.Fatalf("renewal refused: %v", err)
	}
	if err := b.Lease(ctx, time.Minute); err == nil {
		t.Fatal("two reconcilers at once")
	}
	a.Release(ctx)
	if err := b.Lease(ctx, time.Minute); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

// A rolled-back change keeps its ticket open for a person. A new start must open a new ticket,
// not take that one over.
func TestEngineStartDoesNotAdoptARolledBackTicket(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	e := r.mustEngine()
	rs, err := e.Start(ctx, "gw", []string{"cobalt"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rb := rs[0]
	rb.State = RolledBack
	rb.Events = append(rb.Events, Event{At: r.clock.Now(), State: RolledBack, Msg: "ROLLED BACK"})
	if err := e.save(ctx, rb); err != nil {
		t.Fatal(err)
	}
	r.real = r.real.Add(2 * time.Minute) // a different minute: a different rotation ID
	again, err := e.Start(ctx, "gw", []string{"cobalt"}, nil)
	if err != nil || len(again) != 1 {
		t.Fatal(again, err)
	}
	if again[0].TicketID == rb.TicketID || again[0].ID == rb.ID {
		t.Fatalf("took over the rolled-back ticket %s", rb.TicketID)
	}
	all, _ := e.Rotations(ctx, true)
	if len(all) != 2 {
		t.Fatalf("%d rotations, want the rolled-back one kept plus the new one", len(all))
	}
	for _, x := range all {
		if x.ID == rb.ID && (x.State != RolledBack || len(x.Events) != 2) {
			t.Fatalf("rolled-back history changed: %+v", x)
		}
	}
}
