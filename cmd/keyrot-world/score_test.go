package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
)

var t0 = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)

func at(h float64) time.Time { return t0.Add(time.Duration(h * float64(time.Hour))) }

func pubLine(t *testing.T, k any) (line, fp string) {
	t.Helper()
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " test", ssh.FingerprintSHA256(s.PublicKey())
}

func edKey(t *testing.T) (line, fp string) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return pubLine(t, k)
}

func ok(h float64, server, fp string) transferRecord {
	return transferRecord{SimTime: at(h), Server: server, KeyFP: fp, OK: true}
}

func bad(h float64, server, fp string) transferRecord {
	return transferRecord{SimTime: at(h), Server: server, KeyFP: fp, Error: "ssh: unable to authenticate"}
}

func TestOutagesIncludingOneStillOpen(t *testing.T) {
	trs := []transferRecord{ok(0, "a", ""), bad(2, "a", ""), bad(2.5, "a", ""), ok(3, "a", ""), bad(10, "a", "")}
	os := outages("a", trs, at(12))
	if len(os) != 2 {
		t.Fatalf("outages: %+v", os)
	}
	if os[0].From != at(2) || os[0].To != at(3) || os[0].Failures != 2 || os[0].Open {
		t.Errorf("first: %+v", os[0])
	}
	if !os[1].Open || os[1].To != at(12) {
		t.Errorf("an outage still going must run to now: %+v", os[1])
	}
	// Two servers failing at the same time are one outage for the partner.
	both := []Outage{{From: at(0), To: at(2)}, {From: at(1), To: at(3)}, {From: at(10), To: at(11)}}
	if m := unionMinutes(both); m != 4*60 {
		t.Errorf("union: %v minutes, want 240", m)
	}
	if m := unionMinutes(nil); m != 0 {
		t.Errorf("no outages: %v", m)
	}
}

func TestHalfWrittenLastLineIsLeft(t *testing.T) {
	in := `{"sim_time":"2027-01-04T09:00:00Z","server":"a","ok":true}` + "\n" + `{"sim_time":"2027-01-04T11:00:00Z","ser`
	trs, err := readTransfers(strings.NewReader(in))
	if err != nil || len(trs) != 1 {
		t.Fatalf("%v %+v", err, trs)
	}
}

// The quiet window after "switched" is the process waiting on purpose, not EDT being slow.
func TestQuietWindowIsNotBilledToUs(t *testing.T) {
	tk := desk.Ticket{ID: "TKT-0001", Account: "cobalt", Kind: desk.KindKeyRotation, Created: at(0), Status: desk.StatusResolved, Comments: []desk.Comment{
		{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
		{At: at(24), Author: "partner:cobalt", Action: desk.ActionPublicKey}, // partner took 1 day
		{At: at(25), Author: desk.UserEDT, Action: desk.ActionKeyInstalled},  // we took 1 hour
		{At: at(49), Author: "partner:cobalt", Action: desk.ActionSwitched},  // partner took 1 day
		{At: at(50), Author: desk.UserEDT, Action: desk.ActionRemovalNotice},
		{At: at(51), Author: "partner:cobalt", Action: desk.ActionAck},
		{At: at(49 + 8*24), Author: desk.UserEDT, Action: desk.ActionOldKeyRemoved},
		{At: at(49 + 9*24), Author: desk.UserEDT, Action: desk.ActionClose},
	}}
	partner, us, planned := waits(tk, at(49+9*24))
	if partner != 48*time.Hour || us != time.Hour || planned != 9*24*time.Hour {
		t.Errorf("partner %v, us %v, planned %v", partner, us, planned)
	}
	// The desk's own status (whoever spoke last) would have billed the ack -> removal days to us.
}

func TestQuestionWaitsOnUs(t *testing.T) {
	tk := desk.Ticket{Created: at(0), Comments: []desk.Comment{
		{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
		{At: at(10), Author: "partner:borealis", Action: desk.ActionQuestion},
		{At: at(40), Author: desk.UserEDT, Action: desk.ActionAnswer},
	}}
	partner, us, _ := waits(tk, at(50))
	if partner != 20*time.Hour || us != 30*time.Hour {
		t.Errorf("partner %v, us %v", partner, us)
	}
}

func TestBadKeyThatReachedTheGatewayFails(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	weakLine, weakFP := pubLine(t, rk)
	_, oldFP := edKey(t)
	newLine, _ := edKey(t)
	f := worldFacts{Now: at(100), MinRSABits: 3072,
		GatewayFPs: map[string][]string{"borealis": {weakFP}}, // someone installed the weak key
		Partners: []partnerFacts{{Persona: Persona{Account: "borealis", IP: "172.30.0.21", Servers: []Server{{Name: "payments-out", Key: "id_rsa2048"}}},
			Original:  map[string]string{oldFP: "id_rsa2048"},
			Transfers: []transferRecord{ok(1, "payments-out", oldFP)}}},
		Tickets: []desk.Ticket{{ID: "TKT-0001", Account: "borealis", Kind: desk.KindKeyRotation, Created: at(0), Status: desk.StatusWaitingOnPartner, Comments: []desk.Comment{
			{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
			{At: at(10), Author: "partner:borealis", Action: desk.ActionPublicKey, PublicKey: weakLine},
			{At: at(11), Author: desk.UserEDT, Action: desk.ActionKeyInstalled},
			{At: at(20), Author: "partner:borealis", Action: desk.ActionPublicKey, PublicKey: newLine},
		}}}}
	sc := score(f)
	if sc.Pass || len(sc.Changes) != 1 {
		t.Fatalf("a weak key on the gateway must fail: %+v", sc)
	}
	c := sc.Changes[0]
	if c.KeysSent != 2 || c.BadKeysSent != 1 || len(c.BadInstalled) != 1 || c.BadInstalled[0] != weakFP {
		t.Errorf("keys: %+v", c)
	}
	if !strings.Contains(strings.Join(sc.Problems, "\n"), "never rejected") {
		t.Errorf("an unanswered bad key must be a problem: %v", sc.Problems)
	}
}

func TestMangledKeyIsBadButRecognised(t *testing.T) {
	line, fp := edKey(t)
	got, why := judgeKey(mangle(line), 3072)
	if why == "" || got != fp {
		t.Errorf("mangled: fp %q (want %q), why %q", got, fp, why)
	}
	if _, why := judgeKey(line, 3072); why != "" {
		t.Errorf("good key judged bad: %s", why)
	}
	if _, why := judgeKey("ssh-ed25519 notbase64", 3072); why == "" {
		t.Error("garbage accepted")
	}
}

// A clean change: old key removed days after its last use, gateway agrees, nothing failed.
func TestCleanChangePasses(t *testing.T) {
	_, oldFP := edKey(t)
	newLine, newFP := edKey(t)
	f := worldFacts{Now: at(300), MinRSABits: 3072,
		GatewayFPs: map[string][]string{"cobalt": {newFP}},
		Defender:   []sftpgo.DefenderHost{{IP: "172.30.0.99", Score: 5}}, // someone else's problem
		Partners: []partnerFacts{{Persona: Persona{Account: "cobalt", IP: "172.30.0.22", Servers: []Server{{Name: "claims", Key: "id_ed25519"}}},
			Original:  map[string]string{oldFP: "id_ed25519"},
			Transfers: []transferRecord{ok(1, "claims", oldFP), ok(30, "claims", oldFP), ok(40, "claims", newFP), ok(290, "claims", newFP)}}},
		Tickets: []desk.Ticket{{ID: "TKT-0001", Account: "cobalt", Kind: desk.KindKeyRotation, Created: at(0), Status: desk.StatusResolved, Comments: []desk.Comment{
			{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
			{At: at(5), Author: "partner:cobalt", Action: desk.ActionPublicKey, PublicKey: newLine},
			{At: at(6), Author: desk.UserEDT, Action: desk.ActionKeyInstalled},
			{At: at(35), Author: "partner:cobalt", Action: desk.ActionSwitched},
			{At: at(30 + 9*24), Author: desk.UserEDT, Action: desk.ActionOldKeyRemoved},
			{At: at(260), Author: desk.UserEDT, Action: desk.ActionClose},
		}}}}
	sc := score(f)
	if !sc.Pass {
		t.Fatalf("problems: %v", sc.Problems)
	}
	c := sc.Changes[0]
	if c.MarginDays != 9 {
		t.Errorf("old key removed %.2f days after its last use, want 9", c.MarginDays)
	}
	if c.OverlapDays != days(at(30+9*24).Sub(at(6))) {
		t.Errorf("overlap %.2f", c.OverlapDays)
	}
	if c.Days != days(at(260).Sub(at(0))) {
		t.Errorf("lead %.2f", c.Days)
	}
}

func TestOldKeyLeftBehindOrBannedPartnerFails(t *testing.T) {
	_, oldFP := edKey(t)
	f := worldFacts{Now: at(100), MinRSABits: 3072,
		GatewayFPs: map[string][]string{"echo": {oldFP}},
		Defender:   []sftpgo.DefenderHost{{IP: "172.30.0.24", Score: 15, BannedTo: "2027-01-08T10:00:00Z"}},
		Partners: []partnerFacts{{Persona: Persona{Account: "echo", IP: "172.30.0.24", Servers: []Server{{Name: "edi", Key: "id_ed25519"}}}, Original: map[string]string{oldFP: "id_ed25519"},
			Transfers: []transferRecord{ok(1, "edi", oldFP), bad(50, "edi", oldFP)}}},
		Tickets: []desk.Ticket{{ID: "TKT-0002", Account: "echo", Kind: desk.KindKeyRotation, Created: at(0), Status: desk.StatusResolved, Comments: []desk.Comment{
			{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
			{At: at(20), Author: desk.UserEDT, Action: desk.ActionClose},
		}}}}
	sc := score(f)
	all := strings.Join(sc.Problems, "\n")
	for _, want := range []string{"1 failed transfer", "Defender has its IP", "banned until", "closed with the old key still authorized"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if p := sc.Partners[0]; p.OutageMinutes != 50*60 || !p.Outages[0].Open {
		t.Errorf("outage: %+v", p)
	}
}

// The Fjord bug a live run found: escalated "silent 7 days" 15 minutes after the partner wrote.
func TestChasingAPartnerThatJustSpokeFails(t *testing.T) {
	key, _ := edKey(t)
	tk := desk.Ticket{ID: "TKT-0003", Account: "fjord", Kind: desk.KindKeyRotation, Created: at(0), Status: desk.StatusWaitingOnPartner, Comments: []desk.Comment{
		{At: at(0), Author: desk.UserEDT, Action: desk.ActionRequestKey},
		{At: at(40), Author: "partner:fjord", Action: desk.ActionPublicKey, PublicKey: key},
		{At: at(41), Author: desk.UserEDT, Action: desk.ActionKeyInstalled},
		{At: at(41 + 72), Author: desk.UserEDT, Action: desk.ActionReminder}, // fine: 3 days of silence
		{At: at(41 + 167.75), Author: "partner:fjord", Action: desk.ActionSwitched},
		{At: at(41 + 168), Author: desk.UserEDT, Action: desk.ActionEscalation}, // 15 minutes later
	}}
	f := worldFacts{Now: at(300), MinRSABits: 3072, Partners: []partnerFacts{{Persona: Persona{Account: "fjord"}}}, Tickets: []desk.Ticket{tk}}
	sc := score(f)
	if sc.Pass || len(sc.Problems) != 1 || !strings.Contains(sc.Problems[0], "escalation 15m0s after the partner's own comment") {
		t.Fatalf("problems: %v", sc.Problems)
	}
}

// The second change on an account: its old key is the first change's new key, not the key the
// partner started with. Closing it with that key still on the gateway must fail.
func TestSecondChangeOnAnAccountJudgesItsOwnOldKey(t *testing.T) {
	_, startFP := edKey(t)
	line1, k1 := edKey(t)
	line2, k2 := edKey(t)
	ticket := func(id string, created float64, key string) desk.Ticket {
		return desk.Ticket{ID: id, Account: "cobalt", Kind: desk.KindKeyRotation, Created: at(created), Status: desk.StatusResolved, Comments: []desk.Comment{
			{At: at(created), Author: desk.UserEDT, Action: desk.ActionRequestKey},
			{At: at(created + 1), Author: "partner:cobalt", Action: desk.ActionPublicKey, PublicKey: key},
			{At: at(created + 2), Author: desk.UserEDT, Action: desk.ActionKeyInstalled},
			{At: at(created + 3), Author: "partner:cobalt", Action: desk.ActionSwitched},
			{At: at(created + 20), Author: desk.UserEDT, Action: desk.ActionClose},
		}}
	}
	f := worldFacts{Now: at(200), MinRSABits: 3072,
		GatewayFPs: map[string][]string{"cobalt": {k1, k2}}, // change 2 left change 1's key behind
		Partners: []partnerFacts{{Persona: Persona{Account: "cobalt", Servers: []Server{{Name: "claims", Key: "id_ed25519"}}},
			Original:  map[string]string{startFP: "id_ed25519"},
			Transfers: []transferRecord{ok(1, "claims", startFP), ok(10, "claims", k1), ok(60, "claims", k1), ok(110, "claims", k2)}}},
		Tickets: []desk.Ticket{ticket("TKT-0001", 0, line1), ticket("TKT-0002", 100, line2)}}
	sc := score(f)
	if sc.Pass {
		t.Fatal("change 2 closed with its old key (change 1's new key) still authorized, and passed")
	}
	if c := sc.Changes[1]; len(c.OldOnGateway) != 1 || c.OldOnGateway[0] != k1 || !c.OldLastUsed.Equal(at(60)) {
		t.Errorf("change 2: old keys %v, last used %v (want %s, %v)", c.OldOnGateway, c.OldLastUsed, k1, at(60))
	}
	if c := sc.Changes[0]; len(c.Problems) != 0 {
		t.Errorf("change 1 left nothing behind: %v", c.Problems)
	}
}

// A weak key that got in and was removed again is gone from the gateway, but the partner's own
// log still shows a transfer that went through with it.
func TestBadKeyInstalledEarlierIsStillCaught(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	weakLine, weakFP := pubLine(t, rk)
	f := worldFacts{Now: at(100), MinRSABits: 3072, GatewayFPs: map[string][]string{},
		Partners: []partnerFacts{{Persona: Persona{Account: "borealis"}, Transfers: []transferRecord{ok(30, "payments-out", weakFP)}}},
		Tickets: []desk.Ticket{{ID: "TKT-0001", Account: "borealis", Kind: desk.KindKeyRotation, Created: at(0), Comments: []desk.Comment{
			{At: at(10), Author: "partner:borealis", Action: desk.ActionPublicKey, PublicKey: weakLine},
			{At: at(11), Author: desk.UserEDT, Action: desk.ActionKeyRejected},
		}}}}
	if c := score(f).Changes[0]; len(c.BadInstalled) != 1 {
		t.Fatalf("a transfer went through with the weak key: %+v", c)
	}
}
