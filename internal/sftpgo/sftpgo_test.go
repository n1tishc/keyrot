package sftpgo

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
)

// fakeGateway mimics the SFTPGo admin API closely enough to catch the replace-whole-user trap:
// PUT stores the body as the new record, so a missing status disables the user and a missing
// public_keys clears every key - exactly like the real server.
type fakeGateway struct {
	mu    sync.Mutex
	users map[string]map[string]any
	puts  int
	// onPut, if set, runs after a PUT is stored (simulates a concurrent admin edit).
	onPut func(name string, u map[string]any)
}

const testKey = "test-api-key"

func newFake() (*fakeGateway, *httptest.Server) {
	f := &fakeGateway{users: map[string]map[string]any{}}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-SFTPGO-API-KEY") != testKey {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid API key","message":""}`))
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v2/users", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []map[string]any
		for _, u := range f.users {
			out = append(out, u)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	mux.HandleFunc("GET /api/v2/users/{name}", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		u, ok := f.users[r.PathValue("name")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found","message":""}`))
			return
		}
		_ = json.NewEncoder(w).Encode(u)
	}))
	mux.HandleFunc("PUT /api/v2/users/{name}", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		name := r.PathValue("name")
		if _, ok := f.users[name]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Full replace, zero values for anything omitted.
		if _, ok := body["status"]; !ok {
			body["status"] = 0
		}
		if _, ok := body["public_keys"]; !ok {
			body["public_keys"] = []any{}
		}
		body["username"] = name
		f.users[name] = body
		f.puts++
		if f.onPut != nil {
			f.onPut(name, body)
		}
		_, _ = w.Write([]byte(`{"message":"User updated"}`))
	}))
	mux.HandleFunc("GET /api/v2/defender/hosts", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"a","ip":"10.0.0.5","score":3},{"id":"b","ip":"10.0.0.9","score":15,"ban_time":"2026-12-12T08:00:00Z"}]`))
	}))
	return f, httptest.NewServer(mux)
}

func (f *fakeGateway) add(name string, keys []string, extra map[string]any) {
	u := map[string]any{"username": name, "status": 1, "public_keys": keys,
		"permissions": map[string]any{"/": []any{"*"}}, "home_dir": "/srv/sftpgo/data/" + name,
		"filters":    map[string]any{"denied_login_methods": []any{"password", "keyboard-interactive"}},
		"created_at": time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC).UnixMilli()}
	for k, v := range extra {
		u[k] = v
	}
	f.users[name] = u
}

func edKey(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

func rsaKey(t *testing.T, bits int, comment string) (string, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(&k.PublicKey)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

func TestAddKeyKeepsEverything(t *testing.T) {
	f, srv := newFake()
	defer srv.Close()
	old, oldFP := edKey(t, "partner-old")
	f.add("borealis", []string{old}, map[string]any{"description": "Borealis Bank", "quota_size": 12345})
	c := New(srv.URL, testKey)
	ctx := context.Background()

	nk, newFP := edKey(t, "partner-new")
	added := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	if err := c.AddKey(ctx, "borealis", nk, KeyRecord{Added: added, Ref: "CHG-1"}); err != nil {
		t.Fatal(err)
	}
	u, err := c.GetUser(ctx, "borealis")
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != 1 {
		t.Fatalf("status = %d; the PUT disabled the account", u.Status)
	}
	fps := fingerprints(u)
	if len(fps) != 2 || fps[0] != oldFP || fps[1] != newFP {
		t.Fatalf("keys = %v, want [old new]", fps)
	}
	if u.Description != "Borealis Bank" || u.Raw["quota_size"].(float64) != 12345 {
		t.Fatalf("unrelated fields were not preserved: %+v", u.Raw)
	}
	if u.PasswordLoginAllowed() {
		t.Fatal("login filters were lost (password login is allowed again)")
	}
	reg, ok := u.Registry()
	if !ok || !reg[newFP].Added.Equal(added) || reg[newFP].Ref != "CHG-1" {
		t.Fatalf("registry = %+v ok=%v", reg, ok)
	}

	// Idempotent: adding again changes nothing.
	puts := f.puts
	if err := c.AddKey(ctx, "borealis", nk, KeyRecord{Added: added}); err != nil {
		t.Fatal(err)
	}
	u, _ = c.GetUser(ctx, "borealis")
	if len(u.PublicKeys) != 2 || f.puts != puts {
		t.Fatalf("duplicate add: %d keys, %d extra PUTs", len(u.PublicKeys), f.puts-puts)
	}
}

func TestAddKeyLeavesAdminFreeText(t *testing.T) {
	f, srv := newFake()
	defer srv.Close()
	old, _ := edKey(t, "x")
	f.add("cobalt", []string{old}, map[string]any{"additional_info": "contract #44, call Dana before changes"})
	c := New(srv.URL, testKey)
	nk, _ := edKey(t, "y")
	if err := c.AddKey(context.Background(), "cobalt", nk, KeyRecord{Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	u, _ := c.GetUser(context.Background(), "cobalt")
	if u.AdditionalInfo != "contract #44, call Dana before changes" {
		t.Fatalf("admin note overwritten: %q", u.AdditionalInfo)
	}
	if len(u.PublicKeys) != 2 {
		t.Fatalf("keys: %d", len(u.PublicKeys))
	}
}

func TestAddKeyDetectsConcurrentEdit(t *testing.T) {
	f, srv := newFake()
	defer srv.Close()
	a, _ := edKey(t, "a")
	b, _ := edKey(t, "b")
	f.add("delta", []string{a, b}, nil)
	// Another admin removes key b right after our PUT lands.
	f.onPut = func(name string, u map[string]any) {
		keys := u["public_keys"].([]any)
		u["public_keys"] = []any{keys[0], keys[2]}
		f.onPut = nil
	}
	c := New(srv.URL, testKey)
	nk, _ := edKey(t, "new")
	err := c.AddKey(context.Background(), "delta", nk, KeyRecord{})
	if err == nil || !strings.Contains(err.Error(), "disappeared") {
		t.Fatalf("want concurrent-edit error, got %v", err)
	}
}

func TestRemoveKey(t *testing.T) {
	f, srv := newFake()
	defer srv.Close()
	old, oldFP := edKey(t, "old")
	nk, newFP := edKey(t, "new")
	f.add("echo", []string{old, nk}, nil)
	c := New(srv.URL, testKey)
	ctx := context.Background()
	if err := c.RemoveKey(ctx, "echo", oldFP); err != nil {
		t.Fatal(err)
	}
	u, _ := c.GetUser(ctx, "echo")
	if fps := fingerprints(u); len(fps) != 1 || fps[0] != newFP || u.Status != 1 {
		t.Fatalf("after remove: %v status %d", fps, u.Status)
	}
	if err := c.RemoveKey(ctx, "echo", newFP); err == nil || !strings.Contains(err.Error(), "only key") {
		t.Fatalf("removing the last key must be refused, got %v", err)
	}
	if err := c.RemoveKey(ctx, "echo", oldFP); err == nil {
		t.Fatal("removing an absent key must fail")
	}
}

func TestAPIErrors(t *testing.T) {
	_, srv := newFake()
	defer srv.Close()
	c := New(srv.URL, "wrong")
	_, err := c.ListUsers(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 401 || !strings.Contains(err.Error(), "invalid API key") {
		t.Fatalf("got %v", err)
	}
	c = New(srv.URL, testKey)
	if _, err := c.GetUser(context.Background(), "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	hosts, err := c.DefenderHosts(context.Background())
	if err != nil || len(hosts) != 2 || hosts[0].Banned() || !hosts[1].Banned() || hosts[1].BanTime.IsZero() {
		t.Fatalf("defender hosts %+v err %v", hosts, err)
	}
}

func TestParseLogins(t *testing.T) {
	log := `{"level":"info","time":"2026-12-12T07:30:55.150","sender":"common","message":"defender initialized"}
{"level":"info","time":"2026-12-12T07:30:56.426","sender":"login","ip":"172.17.0.1","username":"partner1","method":"publickey: SHA256:7bhPsaMfhSlrrLY88+XaVveCwXOiPLmHgm+q2vXsVJw:partner-old (ssh-ed25519)","protocol":"SSH","connection_id":"6d","client":"SSH-2.0-OpenSSH_10.5","encrypted":true}
not json at all
{"level":"info","time":"2026-12-12T09:00:00.000","sender":"login","ip":"172.17.0.1","username":"partner1","method":"publickey: SHA256:7bhPsaMfhSlrrLY88+XaVveCwXOiPLmHgm+q2vXsVJw:partner-old (ssh-ed25519)","protocol":"SSH"}
{"level":"info","time":"2026-12-12T08:00:00.000","sender":"login","ip":"172.17.0.2","username":"partner1","method":"publickey: SHA256:8uy4AE29FGdo22nf5aix/LMoGxJC3JGUwvO8qkDR6kU:with: colons (ssh-ed25519)","protocol":"SSH"}
{"level":"info","time":"2026-12-12T08:30:00.000","sender":"login","ip":"172.17.0.3","username":"web","method":"password","protocol":"HTTP"}
`
	ls, err := ParseLogins(strings.NewReader(log))
	if err != nil || len(ls) != 4 {
		t.Fatalf("logins %d err %v", len(ls), err)
	}
	if ls[0].Fingerprint != "SHA256:7bhPsaMfhSlrrLY88+XaVveCwXOiPLmHgm+q2vXsVJw" || ls[0].KeyComment != "partner-old" || ls[0].KeyType != "ssh-ed25519" {
		t.Fatalf("parsed %+v", ls[0])
	}
	if ls[2].KeyComment != "with: colons" {
		t.Fatalf("comment with colons: %q", ls[2].KeyComment)
	}
	if ls[3].Fingerprint != "" {
		t.Fatal("password login must have no fingerprint")
	}
	u := KeyUsage(ls)["partner1"]
	old := u["SHA256:7bhPsaMfhSlrrLY88+XaVveCwXOiPLmHgm+q2vXsVJw"]
	if old.Logins != 2 || !old.LastUsed.Equal(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("usage %+v", old)
	}
	if missing, err := ReadLogins("/nonexistent/sftpgo.log"); err != nil || missing != nil {
		t.Fatalf("missing log file: %v %v", missing, err)
	}
}

func TestInspectAndEvaluate(t *testing.T) {
	f, srv := newFake()
	defer srv.Close()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	weak, weakFP := rsaKey(t, 2048, "borealis-prod")
	fresh, freshFP := edKey(t, "cobalt created=2026-11-30")
	shared, _ := edKey(t, "shared-batch")
	reg := `{"keyrot":{"keys":{"` + weakFP + `":{"added":"2023-05-01T00:00:00Z","ref":"onboarding"}}}}`
	f.add("borealis", []string{weak}, map[string]any{"additional_info": reg})
	f.add("cobalt", []string{fresh, shared}, nil)
	f.add("delta", []string{shared}, map[string]any{"filters": map[string]any{}}) // password allowed
	f.add("tmp_test", []string{"not a key"}, nil)

	gw := inventory.Gateway{Name: "gw", Partners: []inventory.Partner{
		{Account: "borealis", Partner: "Borealis Bank"}, {Account: "cobalt", Partner: "Cobalt Health"},
		{Account: "delta", Partner: "Delta Logistics"}, {Account: "echo", Partner: "Echo Freight"}}}
	usage := map[string]map[string]Usage{"cobalt": {freshFP: {LastUsed: now.Add(-time.Hour), Logins: 3}}}
	accts, err := Inspect(context.Background(), New(srv.URL, testKey), gw, usage, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != 5 || accts[3].Account != "echo" || accts[3].OnGateway || accts[4].Account != "tmp_test" || accts[4].InInventory {
		t.Fatalf("accounts %+v", accts)
	}
	b := accts[0].Keys[0]
	if b.AgeSource != audit.AgeFromRegistry || b.Added.Year() != 2023 || b.Ref != "onboarding" || b.Bits != 2048 {
		t.Fatalf("borealis key %+v", b)
	}
	c := accts[1].Keys[0]
	if c.AgeSource != audit.AgeFromComment || c.Logins != 3 || c.LastUsed == nil {
		t.Fatalf("cobalt key %+v", c)
	}

	got := map[string][]audit.Code{}
	for _, fd := range Evaluate(inventory.DefaultPolicy, now, accts) {
		got[fd.Endpoint] = append(got[fd.Endpoint], fd.Code)
		if strings.Contains(fd.Remediation, "keyrot rotate") {
			t.Errorf("%s %s: outbound remediation on an inbound account: %s", fd.Endpoint, fd.Code, fd.Remediation)
		}
	}
	want := map[string][]audit.Code{
		"gw/borealis": {audit.WeakKeySize, audit.KeyTooOld},
		"gw/cobalt":   {audit.DuplicateKey},
		"gw/delta":    {audit.PasswordLogin, audit.DuplicateKey},
		"gw/echo":     {audit.MissingAccount},
		"gw/tmp_test": {audit.UnmanagedAccount, audit.UnparseableKey},
	}
	for ep, codes := range want {
		if strings.Join(codeStrings(got[ep]), ",") != strings.Join(codeStrings(codes), ",") {
			t.Errorf("%s: got %v want %v", ep, got[ep], codes)
		}
	}
}

func codeStrings(cs []audit.Code) []string {
	var s []string
	for _, c := range cs {
		s = append(s, string(c))
	}
	return s
}

func TestAttachDefender(t *testing.T) {
	accts := []Account{
		{Gateway: "gw", Account: "delta", OnGateway: true, InInventory: true, Enabled: true, AllowedIP: []string{"172.30.0.23/32"}},
		{Gateway: "gw", Account: "cobalt", OnGateway: true, InInventory: true, Enabled: true, AllowedIP: []string{"172.30.0.22"}},
		{Gateway: "gw", Account: "anywhere", OnGateway: true, InInventory: true, Enabled: true},
	}
	hosts := []DefenderHost{{IP: "172.30.0.23", Score: 12, BannedTo: "2026-12-12T09:00:00Z"}, {IP: "172.30.0.22", Score: 2}, {IP: "10.9.9.9", Score: 5}}
	AttachDefender(accts, hosts)
	if !accts[0].Banned() || accts[0].DefenderScore() != 12 {
		t.Fatalf("delta: %+v", accts[0].Defender)
	}
	if accts[1].Banned() || accts[1].DefenderScore() != 2 {
		t.Fatalf("cobalt (bare IP allow-list entry): %+v", accts[1].Defender)
	}
	if len(accts[2].Defender) != 0 {
		t.Fatalf("an account with no allow-list must not collect strangers' scores: %+v", accts[2].Defender)
	}
	got := map[string][]audit.Code{}
	for _, fd := range Evaluate(inventory.DefaultPolicy, time.Now(), accts) {
		got[fd.Account] = append(got[fd.Account], fd.Code)
	}
	if len(got["delta"]) != 1 || got["delta"][0] != audit.PartnerBanned {
		t.Errorf("delta findings %v", got["delta"])
	}
	if len(got["cobalt"]) != 1 || got["cobalt"][0] != audit.LoginFailures {
		t.Errorf("cobalt findings %v", got["cobalt"])
	}
}

// A log emptied under a live writer (copytruncate) starts with megabytes of NULs; a corrupt
// writer can leave one enormous line. Neither may hide the logins around them.
func TestParseLoginsSurvivesHolesAndJunk(t *testing.T) {
	rec := func(at string) string {
		return `{"level":"info","time":"2026-12-12T` + at + `","sender":"login","ip":"172.30.0.22","username":"cobalt","method":"publickey: SHA256:abc:c (ssh-ed25519)","protocol":"SSH"}`
	}
	log := strings.Repeat("\x00", 5<<20) + rec("08:00:00.000") + "\n" +
		strings.Repeat("x", 3<<20) + "\n" +
		rec("09:00:00.000") + "\n" + rec("10:00:00.000") // last line without newline: still parsed
	ls, err := ParseLogins(strings.NewReader(log))
	if err != nil || len(ls) != 3 {
		t.Fatalf("logins %d err %v", len(ls), err)
	}
	if ls[0].Time.Hour() != 8 || ls[1].Time.Hour() != 9 || ls[2].Time.Hour() != 10 {
		t.Errorf("times: %v %v %v", ls[0].Time, ls[1].Time, ls[2].Time)
	}
}
