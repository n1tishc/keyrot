package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"
	"gopkg.in/yaml.v3"

	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

var packs = []string{"calm", "bank-freeze", "bad-partner-week", "inbound-migration"}

// TestScenarioPacksLoad: every pack loads, keeps the base's cast (the containers are fixed),
// and survives being written out resolved for the containers.
func TestScenarioPacksLoad(t *testing.T) {
	base, err := LoadScenario(filepath.Join("..", "..", "world", "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range packs {
		t.Run(name, func(t *testing.T) {
			sc, err := LoadScenario(filepath.Join("..", "..", "world", "scenarios", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if len(sc.Partners) != len(base.Partners) || len(sc.Vendors) != len(base.Vendors) {
				t.Fatalf("cast changed: %d partners, %d vendors", len(sc.Partners), len(sc.Vendors))
			}
			for i, p := range sc.Partners {
				if b := base.Partners[i]; p.Account != b.Account || p.IP != b.IP {
					t.Errorf("partner %d: %s at %s, base %s at %s", i, p.Account, p.IP, b.Account, b.IP)
				}
			}
			for i, v := range sc.Vendors {
				if b := base.Vendors[i]; v.Name != b.Name || v.SFTPPort != b.SFTPPort || v.AdminPort != b.AdminPort {
					t.Errorf("vendor %d: %s moved", i, v.Name)
				}
			}
			if len(sc.Campaigns.Inbound)+len(sc.Campaigns.Outbound) == 0 {
				t.Error("a pack that starts no key change")
			}
			out := filepath.Join(t.TempDir(), "scenario.yaml")
			if err := SaveScenario(sc, out); err != nil {
				t.Fatal(err)
			}
			back, err := LoadScenario(out)
			if err != nil {
				t.Fatal(err)
			}
			// (compared as YAML: an empty list and no list are the same to the bots)
			if a, b := mustYAML(t, sc), mustYAML(t, back); a != b {
				t.Errorf("resolved scenario does not round-trip:\n%s\n---\n%s", a, b)
			}
		})
	}
	calm, _ := LoadScenario(filepath.Join("..", "..", "world", "scenarios", "calm.yaml"))
	b, _ := calm.Persona("borealis")
	if b.Behaviors.SendsWeakKey != 0 || b.Name != "Borealis Bank" || len(b.ChangeFreeze) != 1 {
		t.Errorf("calm borealis: a pack must change only what it names: %+v", b)
	}
	if d, _ := calm.Persona("delta"); d.Servers[1].Forgotten {
		t.Error("calm: delta's batch server is still forgotten")
	}
}

func TestScenarioPackErrors(t *testing.T) {
	dir := t.TempDir()
	base, _ := os.ReadFile(filepath.Join("..", "..", "world", "scenario.yaml"))
	_ = os.WriteFile(filepath.Join(dir, "base.yaml"), base, 0o644)
	for name, body := range map[string]string{
		"new partner":      "extends: base.yaml\npartners:\n  - {account: zulu, ip: 172.30.0.99}\n",
		"unknown field":    "extends: base.yaml\npartners:\n  - {account: cobalt, colour: blue}\n",
		"maintenance >=2d": "extends: base.yaml\nchaos:\n  - {kind: vendor_maintenance, vendor: corvid, at: 1d, for: 2d}\n",
		"unknown vendor":   "extends: base.yaml\nchaos:\n  - {kind: vendor_maintenance, vendor: nope, at: 1d, for: 2h}\n",
		"unknown kind":     "extends: base.yaml\nchaos:\n  - {kind: meteor, at: 1d}\n",
		"bad sim_start":    "extends: base.yaml\nsim_start: next tuesday\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".yaml")
		_ = os.WriteFile(p, []byte(body), 0o644)
		if _, err := LoadScenario(p); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestReadChaosLatestLineWins(t *testing.T) {
	p := filepath.Join(t.TempDir(), "chaos.jsonl")
	_ = appendChaos(p, ChaosRecord{Kind: ChaosVendorMaintenance, Target: "vendor-corvid", From: at(24)})
	_ = appendChaos(p, ChaosRecord{Kind: ChaosGatewayHostKey, Target: "gateway", From: at(72), To: at(73)})
	_ = appendChaos(p, ChaosRecord{Kind: ChaosVendorMaintenance, Target: "vendor-corvid", From: at(24), To: at(32)})
	got, err := readChaos(p)
	if err != nil || len(got) != 2 || !got[0].To.Equal(at(32)) {
		t.Fatalf("%+v %v", got, err)
	}
	if none, err := readChaos(filepath.Join(t.TempDir(), "missing")); err != nil || none != nil {
		t.Fatalf("missing log: %v %v", none, err)
	}
}

// TestChaosFailuresAreNotKeyrots: failures inside a chaos event's reach, of the kind it
// produces, are reported but not counted; a failed LOGIN in the same window still counts.
func TestChaosFailuresAreNotKeyrots(t *testing.T) {
	_, fp := edKey(t)
	chaos := []ChaosRecord{
		{Kind: ChaosGatewayHostKey, Target: "gateway", From: at(72), To: at(73)},
		{Kind: ChaosVendorMaintenance, Target: "vendor-corvid", From: at(24), To: at(32)},
	}
	mismatch := func(h float64) transferRecord {
		return transferRecord{SimTime: at(h), Server: "claims", KeyFP: fp, Error: "ssh: handshake failed: knownhosts: key mismatch"}
	}
	refused := transferRecord{SimTime: at(72.5), Server: "claims", KeyFP: fp, Error: "dial tcp 172.30.0.10:2022: connect: connection refused"}
	f := worldFacts{Now: at(200), Scale: 1440, Chaos: chaos,
		Partners: []partnerFacts{{Persona: Persona{Account: "cobalt", IP: "172.30.0.22"},
			Transfers: []transferRecord{ok(1, "claims", fp), refused, mismatch(74), mismatch(90), ok(100, "claims", fp)}}},
		Vendors: []vendorFacts{{Vendor: Vendor{Name: "corvid", Account: "acme"}, KeysOn: []string{fp}, Transfers: []outlog.Transfer{
			{SimTime: at(1), Endpoint: "corvid", Fingerprint: fp, OK: true},
			{SimTime: at(25), Endpoint: "corvid", Fingerprint: fp, ErrorKind: sshx.KindTimeout, Error: "i/o timeout"},
			{SimTime: at(30), Endpoint: "corvid", Fingerprint: fp, ErrorKind: sshx.KindTimeout, Error: "i/o timeout"},
			{SimTime: at(36), Endpoint: "corvid", Fingerprint: fp, OK: true},
		}}}}
	sc := score(f)
	if !sc.Pass {
		t.Fatalf("chaos failures counted: %v", sc.Problems)
	}
	p, v := sc.Partners[0], sc.Vendors[0]
	if p.ChaosFailures != 3 || p.OutageMinutes != 0 || p.ChaosOutageMinutes != (100-72.5)*60 {
		t.Errorf("partner: %d chaos failures, %v caused / %v chaos minutes", p.ChaosFailures, p.OutageMinutes, p.ChaosOutageMinutes)
	}
	if v.ChaosFailures != 2 || v.OutageMinutes != 0 {
		t.Errorf("vendor: %d chaos failures, %v minutes", v.ChaosFailures, v.OutageMinutes)
	}

	// The same windows, but the failures are failed logins (a key removed too early), or come
	// long after the maintenance: those are the key change's.
	f.Partners[0].Transfers = append(f.Partners[0].Transfers, transferRecord{SimTime: at(80), Server: "claims", KeyFP: fp, Error: "ssh: unable to authenticate"})
	f.Vendors[0].Transfers = append(f.Vendors[0].Transfers,
		outlog.Transfer{SimTime: at(28), Endpoint: "corvid", Fingerprint: fp, ErrorKind: sshx.KindAuthFailed, Error: "unable to authenticate"},
		outlog.Transfer{SimTime: at(60), Endpoint: "corvid", Fingerprint: fp, ErrorKind: sshx.KindTimeout, Error: "i/o timeout"})
	sc = score(f)
	if sc.Pass || len(sc.Problems) != 2 {
		t.Fatalf("want two problems (cobalt, corvid): %v", sc.Problems)
	}
	if !strings.Contains(sc.Problems[0], "cobalt: 1 failed") || !strings.Contains(sc.Problems[1], "corvid: 2 of our transfers failed") {
		t.Errorf("problems: %v", sc.Problems)
	}
}

func TestHostKeyChangedIsAMismatchNotAnUnknownHost(t *testing.T) {
	mismatch := fmt.Errorf("ssh: handshake failed: %w", &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Filename: "kh", Line: 1}}})
	unknown := fmt.Errorf("ssh: handshake failed: %w", &knownhosts.KeyError{})
	if !hostKeyChanged(mismatch) || hostKeyChanged(unknown) || hostKeyChanged(errors.New("connection refused")) {
		t.Fatal("hostKeyChanged")
	}
	if !strings.Contains(mismatch.Error(), "knownhosts: key mismatch") {
		t.Fatalf("the referee matches %q; the error reads %q", "knownhosts: key mismatch", mismatch)
	}
}

func TestChaosSlackIsFifteenRealSeconds(t *testing.T) {
	if got := chaosSlack(1440); got != 6*time.Hour {
		t.Fatalf("slack at x1440: %v", got)
	}
}

func mustYAML(t *testing.T, v any) string {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
