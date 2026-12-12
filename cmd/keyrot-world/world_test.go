package main

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/simclock"
)

func TestParseDur(t *testing.T) {
	for in, want := range map[string]time.Duration{"90m": 90 * time.Minute, "6h": 6 * time.Hour, "3d": 72 * time.Hour,
		"1d12h": 36 * time.Hour, "0": 0, "": 0} {
		got, err := ParseDur(in)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseDur("xd"); err == nil {
		t.Error("bad duration accepted")
	}
}

func TestSpreadDraw(t *testing.T) {
	s := Spread{Min: Dur(time.Hour), P50: Dur(3 * time.Hour), Max: Dur(10 * time.Hour)}
	r := rand.New(rand.NewPCG(1, 2))
	below := 0
	for i := 0; i < 1000; i++ {
		d := s.Draw(r)
		if d < time.Hour || d > 10*time.Hour {
			t.Fatalf("draw %v outside [1h, 10h]", d)
		}
		if d <= 3*time.Hour {
			below++
		}
	}
	if below < 400 || below > 600 {
		t.Fatalf("p50 not respected: %d/1000 below", below)
	}
}

func TestWorkTime(t *testing.T) {
	p := Persona{
		BusinessHours: inventory.Window{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "09:00", End: "17:00", Timezone: "UTC"},
		ChangeFreeze:  []Freeze{{From: "2026-12-21", To: "2027-01-03"}},
	}
	sat := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) // Saturday
	if got, want := p.workTime(sat), time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("Saturday -> %v, want Monday 09:00", got)
	}
	tueLate := time.Date(2026, 12, 15, 18, 30, 0, 0, time.UTC)
	if got := p.workTime(tueLate); !got.Equal(time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("Tuesday evening -> %v", got)
	}
	inFreeze := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	if got := p.workTime(inFreeze); !got.Equal(time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("freeze -> %v, want Mon 4 Jan 09:00", got)
	}
	if got := (Persona{}).workTime(sat); !got.Equal(sat) {
		t.Errorf("24x7 partner deferred: %v", got)
	}
}

func TestScenarioFileLoads(t *testing.T) {
	sc, err := LoadScenario(filepath.Join("..", "..", "world", "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if sc.TimeScale != 1440 || len(sc.Partners) != 5 {
		t.Fatalf("scenario: scale %v, %d partners", sc.TimeScale, len(sc.Partners))
	}
	ips := map[string]bool{}
	for _, p := range sc.Partners {
		if ips[p.IP] {
			t.Errorf("%s shares IP %s: one Defender ban would hit two partners", p.Account, p.IP)
		}
		ips[p.IP] = true
	}
	d, _ := sc.Persona("delta")
	if !d.Servers[1].Forgotten {
		t.Error("delta's legacy batch server should be the forgotten one")
	}
}

func TestMangle(t *testing.T) {
	_, line := edLine(t)
	m := mangle(line)
	if !strings.Contains(m, "\n") {
		t.Fatal("not wrapped")
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m)); err == nil {
		t.Fatal("a wrapped key still parses; keyrot's VALIDATE would never see the problem")
	}
}

func edLine(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pub, err := ensureKey(dir, seedKey{file: "k", typ: "ed25519", comment: "c"})
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " c"
}

// The Borealis persona end to end against a real desk: asks a question, sends a weak key, sends a
// good one after rejection, switches after installation - each step only in office hours.
func TestBotConversation(t *testing.T) {
	simNow := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) // Monday
	ds, err := desk.NewServer(filepath.Join(t.TempDir(), "desk.json"), func() time.Time { return simNow })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ds.Handler())
	defer srv.Close()
	ctx := context.Background()
	edt := desk.NewClient(srv.URL, desk.UserEDT)

	dir := t.TempDir()
	if _, err := ensureKey(dir, seedKey{file: "id_rsa2048", typ: "rsa", bits: 2048, comment: "old"}); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, nil, 0o600)
	p := Persona{Account: "borealis", IP: "172.30.0.21",
		BusinessHours: inventory.Window{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "09:00", End: "17:00", Timezone: "UTC"},
		ResponseTime:  Spread{Min: Dur(time.Hour), P50: Dur(2 * time.Hour), Max: Dur(4 * time.Hour)},
		SwitchDelay:   Spread{Min: Dur(time.Hour), P50: Dur(time.Hour), Max: Dur(time.Hour)},
		Servers:       []Server{{Name: "payments-out", Key: "id_rsa2048", Every: Dur(6 * time.Hour)}},
		Behaviors:     Behaviors{SendsWeakKey: 1, AsksQuestion: 1}}
	b, err := newBot(botConfig{persona: p, seed: 7, dir: dir, gateway: "127.0.0.1:1", knownHosts: kh,
		desk: desk.NewClient(srv.URL, desk.PartnerUser("borealis")), clock: simclock.Real(), out: io.Discard, tick: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	// step runs the bot's people at sim time at, and returns the ticket.
	step := func(at time.Time, id string) desk.Ticket {
		simNow = at
		if err := b.readTickets(ctx, at); err != nil {
			t.Fatal(err)
		}
		b.work(ctx, at)
		tk, err := edt.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}

	tk, _ := edt.Create(ctx, desk.NewTicket{Account: "borealis", Kind: desk.KindKeyRotation, Subject: "key rotation", Action: desk.ActionRequestKey})
	if got := step(simNow, tk.ID); len(got.Comments) != 1 {
		t.Fatal("answered instantly")
	}
	tk = step(simNow.Add(5*time.Hour), tk.ID) // Monday 15:00: within office hours, response due
	if tk.Last().Action != desk.ActionQuestion {
		t.Fatalf("want a question first, got %+v", tk.Last())
	}
	edt.Comment(ctx, tk.ID, desk.NewComment{Action: desk.ActionAnswer, Body: "confirmed by phone"})
	step(simNow, tk.ID)                                              // reads the answer at 15:00, response due ~17:00+
	tk = step(time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC), tk.ID) // Monday evening: nobody at work
	if tk.Last().Action == desk.ActionPublicKey {
		t.Fatal("sent a key outside office hours")
	}
	tk = step(time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC), tk.ID) // Tuesday morning
	weak := tk.Last()
	if weak.Action != desk.ActionPublicKey || !strings.HasPrefix(weak.PublicKey, "ssh-rsa ") {
		t.Fatalf("want the weak RSA key first, got %+v", weak)
	}
	edt.Comment(ctx, tk.ID, desk.NewComment{Action: desk.ActionKeyRejected, Body: "RSA-2048 is below policy; please send ed25519"})
	step(simNow, tk.ID)
	tk = step(simNow.Add(5*time.Hour), tk.ID)
	good := tk.Last()
	if good.Action != desk.ActionPublicKey || !strings.HasPrefix(good.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("want an ed25519 key after rejection, got %+v", good)
	}
	if b.st.ServerKeys["payments-out"] != "id_rsa2048" {
		t.Fatal("switched before the key was installed")
	}
	edt.Comment(ctx, tk.ID, desk.NewComment{Action: desk.ActionKeyInstalled, Body: "added next to your old key"})
	step(simNow, tk.ID)
	tk = step(simNow.Add(2*time.Hour), tk.ID)
	if tk.Last().Action != desk.ActionSwitched || !strings.HasPrefix(b.st.ServerKeys["payments-out"], "id_ed25519_") {
		t.Fatalf("want switched to the new ed25519 key, got %+v / %v", tk.Last(), b.st.ServerKeys)
	}
	// The private key the partner switched to exists on the partner's side, and it matches the
	// public key it sent.
	s, err := loadSigner(filepath.Join(dir, b.st.ServerKeys["payments-out"]))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(good.PublicKey))
	if ssh.FingerprintSHA256(pub) != ssh.FingerprintSHA256(s.PublicKey()) {
		t.Fatal("the partner switched to a key it did not send")
	}
}
