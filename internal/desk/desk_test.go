package desk

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeskConversation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desk.json")
	simNow := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	s, err := NewServer(path, func() time.Time { return simNow })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()
	edt := NewClient(srv.URL, UserEDT)
	borealis := NewClient(srv.URL, PartnerUser("borealis"))
	cobalt := NewClient(srv.URL, PartnerUser("cobalt"))

	tk, err := edt.Create(ctx, NewTicket{Account: "borealis", Kind: KindKeyRotation, Subject: "SFTP key rotation", Ref: "run-1",
		Action: ActionRequestKey, Body: "Please send a new ed25519 public key."})
	if err != nil {
		t.Fatal(err)
	}
	if tk.ID != "TKT-0001" || tk.Status != StatusWaitingOnPartner || len(tk.Comments) != 1 || !tk.Created.Equal(simNow) {
		t.Fatalf("created %+v", tk)
	}

	// Partners only see their own tickets.
	if l, err := cobalt.List(ctx, Filter{}); err != nil || len(l) != 0 {
		t.Fatalf("cobalt sees %v (%v)", l, err)
	}
	if _, err := cobalt.Get(ctx, tk.ID); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("cobalt read borealis' ticket: %v", err)
	}
	if _, err := cobalt.Comment(ctx, tk.ID, NewComment{Body: "hi"}); err == nil {
		t.Fatal("cobalt commented on borealis' ticket")
	}

	simNow = simNow.Add(72 * time.Hour)
	tk, err = borealis.Comment(ctx, tk.ID, NewComment{Action: ActionPublicKey, PublicKey: "ssh-ed25519 AAAA borealis"})
	if err != nil || tk.Status != StatusWaitingOnEDT || tk.Last().Author != "partner:borealis" || !tk.Updated.Equal(simNow) {
		t.Fatalf("partner reply: %+v %v", tk, err)
	}
	tk, _ = edt.Comment(ctx, tk.ID, NewComment{Action: ActionEscalation, Body: "please hurry"})
	if tk.Priority != "high" {
		t.Fatalf("escalation priority %q", tk.Priority)
	}
	tk, _ = edt.Comment(ctx, tk.ID, NewComment{Action: ActionClose, Body: "done"})
	if tk.Status != StatusResolved {
		t.Fatalf("close: %s", tk.Status)
	}
	if _, err := borealis.Comment(ctx, tk.ID, NewComment{Body: "late"}); err == nil {
		t.Fatal("comment on a resolved ticket accepted")
	}

	// Persisted across restarts.
	s2, err := NewServer(path, func() time.Time { return simNow })
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(s2.Handler())
	defer srv2.Close()
	l, err := NewClient(srv2.URL, UserEDT).List(ctx, Filter{Ref: "run-1"})
	if err != nil || len(l) != 1 || len(l[0].Comments) != 4 {
		t.Fatalf("after restart: %+v %v", l, err)
	}
	tk2, _ := NewClient(srv2.URL, UserEDT).Create(ctx, NewTicket{Account: "cobalt", Subject: "x"})
	if tk2.ID != "TKT-0002" || tk2.Status != StatusOpen {
		t.Fatalf("numbering after restart: %+v", tk2)
	}
	if open, _ := NewClient(srv2.URL, UserEDT).List(ctx, Filter{OpenOnly: true}); len(open) != 1 || open[0].ID != "TKT-0002" {
		t.Fatalf("open filter: %+v", open)
	}

	if _, err := NewClient(srv2.URL, "mallory").List(ctx, Filter{}); err == nil {
		t.Fatal("unknown identity accepted")
	}
}

// A vendor sees only our outbound tickets addressed to it; a partner with the same name never
// sees those, and a vendor cannot open tickets.
func TestVendorSeesOnlyItsOutboundTickets(t *testing.T) {
	s, err := NewServer(filepath.Join(t.TempDir(), "desk.json"), func() time.Time { return time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()
	edt := NewClient(srv.URL, UserEDT)
	out, err := edt.Create(ctx, NewTicket{Account: "atlas", Kind: KindOurKey, Subject: "Our SFTP key", Ref: "OUT-1", Action: ActionAddKey, PublicKey: "ssh-ed25519 AAAA test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := edt.Create(ctx, NewTicket{Account: "atlas", Kind: KindKeyRotation, Subject: "Your key", Ref: "ROT-1"}); err != nil {
		t.Fatal(err)
	}
	vendor := NewClient(srv.URL, VendorUser("atlas"))
	if l, err := vendor.List(ctx, Filter{}); err != nil || len(l) != 1 || l[0].ID != out.ID {
		t.Fatalf("vendor sees %+v (%v)", l, err)
	}
	if l, err := NewClient(srv.URL, PartnerUser("atlas")).List(ctx, Filter{}); err != nil || len(l) != 1 || l[0].Kind != KindKeyRotation {
		t.Fatalf("partner atlas sees %+v (%v)", l, err)
	}
	if _, err := vendor.Comment(ctx, out.ID, NewComment{Action: ActionKeyAdded, Body: "done"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vendor.Create(ctx, NewTicket{Account: "atlas", Kind: KindOurKey, Subject: "x"}); err == nil {
		t.Fatal("a vendor opened a ticket")
	}
}
