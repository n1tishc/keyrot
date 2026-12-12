package main

import (
	"bytes"
	"cmp"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/n1tishc/keyrot/internal/inventory"
)

// Scenario describes the partners' people and systems: how they behave, not what keyrot does.
type Scenario struct {
	// Extends names a base scenario (relative to this file). A scenario pack changes only what it
	// names: top-level fields replace the base's; a partner or vendor entry is merged, field by
	// field, onto the base's entry of the same account or name. The cast itself (who exists, at
	// which IP and port) is the base's: the world's containers are fixed in docker-compose.yml.
	Extends   string    `yaml:"extends,omitempty"`
	TimeScale float64   `yaml:"time_scale"` // 1440: one real minute is one sim day
	Seed      uint64    `yaml:"seed"`       // makes every partner's choices reproducible
	Partners  []Persona `yaml:"partners"`
	Vendors   []Vendor  `yaml:"vendors"`

	// What a run of the pack does (make world SCENARIO=...): where the sim clock starts, how long
	// it runs, which key changes the EDT operator starts, and what goes wrong on the way.
	SimStart  string      `yaml:"sim_start,omitempty"` // RFC 3339 (default: now)
	RunDays   float64     `yaml:"run_days,omitempty"`  // sim days (default 14)
	Campaigns Campaigns   `yaml:"campaigns,omitempty"`
	Chaos     []ChaosSpec `yaml:"chaos,omitempty"`
}

// Campaigns are the key changes a run starts, as the EDT operator would.
type Campaigns struct {
	Inbound  []string `yaml:"inbound,omitempty"`  // partner accounts ("due": every account whose key is due)
	Outbound []string `yaml:"outbound,omitempty"` // vendor endpoints: change OUR key there
}

// Vendor is a company we send files TO: it runs its own SFTP server (another SFTPGo) with an
// account for us, and only its admins can change the keys on that account. We hold our private
// key; they get our public key by ticket, and do with it what they do.
type Vendor struct {
	Name          string           `yaml:"name"`       // desk identity, keyrot endpoint name, service vendor-<name>
	Display       string           `yaml:"display"`    // company name
	Account       string           `yaml:"account"`    // our account on their server
	SFTPPort      int              `yaml:"sftp_port"`  // our egress forwards 127.0.0.1:<port> to vendor-<name>:2022
	AdminPort     int              `yaml:"admin_port"` // their admin API, published for seeding and the referee
	BusinessHours inventory.Window `yaml:"business_hours"`
	ResponseTime  Spread           `yaml:"response_time"`
	JobEvery      Dur              `yaml:"job_every"` // our scheduled transfer to them
	JobRetry      Dur              `yaml:"job_retry"` // after a failed transfer
	StartKey      StartKey         `yaml:"start_key"` // the key we used before keyrot (seeded)
	Accepts       Accepts          `yaml:"accepts"`
	Behaviors     VendorBehaviors  `yaml:"behaviors"`
}

// StartKey is our key on the vendor's server when the world starts.
type StartKey struct {
	Type    string `yaml:"type"` // ed25519 | rsa
	Bits    int    `yaml:"bits"`
	AgeDays int    `yaml:"age_days"` // created this long before the world starts (stamped into the comment as created=YYYY-MM-DD)
}

// Accepts is the vendor's own key policy (empty: anything).
type Accepts struct {
	Types      []string `yaml:"types"` // ssh-ed25519, ssh-rsa, ...
	MinRSABits int      `yaml:"min_rsa_bits"`
}

// VendorBehaviors are per-ticket probabilities (0..1) of the vendor's people doing it their way.
type VendorBehaviors struct {
	ReplacesKey          float64 `yaml:"replaces_key"`           // installs the new key INSTEAD of adding it (kills our overlap)
	RemovesWhenEscalated float64 `yaml:"removes_when_escalated"` // says it will remove the old key, does it only when escalated
	GoesSilent           float64 `yaml:"goes_silent"`
}

// Vendor returns the vendor persona by name.
func (sc *Scenario) Vendor(name string) (Vendor, bool) {
	for _, v := range sc.Vendors {
		if v.Name == name {
			return v, true
		}
	}
	return Vendor{}, false
}

// workTime moves t to the next moment the vendor's support team is at work.
func (v Vendor) workTime(t time.Time) time.Time {
	return Persona{BusinessHours: v.BusinessHours}.workTime(t)
}

// Persona is one trading partner.
type Persona struct {
	Account       string           `yaml:"account"`
	Name          string           `yaml:"name"`
	IP            string           `yaml:"ip"` // fixed source IP (the gateway allow-lists it)
	BusinessHours inventory.Window `yaml:"business_hours"`
	ChangeFreeze  []Freeze         `yaml:"change_freeze"`
	ResponseTime  Spread           `yaml:"response_time"` // how long a ticket waits for them
	SwitchDelay   Spread           `yaml:"switch_delay"`  // key installed -> they switch
	RetryEvery    Dur              `yaml:"retry_every"`   // after a failed transfer (0: next schedule)
	Servers       []Server         `yaml:"servers"`
	Behaviors     Behaviors        `yaml:"behaviors"`
}

// Server is one of the partner's systems that sends files to us on a schedule.
type Server struct {
	Name  string `yaml:"name"`
	Key   string `yaml:"key"`   // private key file in the partner's directory
	Every Dur    `yaml:"every"` // sim time between transfers
	// Forgotten servers are left on the old key when the partner switches (nobody remembered
	// the batch box under the desk) until someone tells them it still logs in with the old key.
	Forgotten bool `yaml:"forgotten"`
}

// Behaviors are per-ticket probabilities (0..1) of human things happening.
type Behaviors struct {
	SendsWeakKey float64 `yaml:"sends_weak_key"` // first key sent is RSA-2048 ("our standard")
	MangledKey   float64 `yaml:"mangled_key"`    // key pasted with a line break
	GoesSilent   float64 `yaml:"goes_silent"`    // ignores the ticket until escalated
	AsksQuestion float64 `yaml:"asks_question"`  // wants the request confirmed first
}

// Freeze is a change freeze (inclusive sim dates): the partner changes nothing.
type Freeze struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// Spread is a response-time distribution: half the draws fall between Min and P50, half
// between P50 and Max.
type Spread struct {
	Min Dur `yaml:"min"`
	P50 Dur `yaml:"p50"`
	Max Dur `yaml:"max"`
}

// Draw samples the spread.
func (s Spread) Draw(r *rand.Rand) time.Duration {
	lo, mid, hi := time.Duration(s.Min), time.Duration(s.P50), time.Duration(s.Max)
	if mid < lo {
		mid = lo
	}
	if hi < mid {
		hi = mid
	}
	u := r.Float64()
	if u < 0.5 {
		return lo + time.Duration(float64(mid-lo)*u*2)
	}
	return mid + time.Duration(float64(hi-mid)*(u-0.5)*2)
}

// Dur is a duration that also accepts days: "90m", "6h", "3d", "1d12h".
type Dur time.Duration

// UnmarshalYAML parses a Dur.
func (d *Dur) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDur(n.Value)
	if err != nil {
		return err
	}
	*d = Dur(v)
	return nil
}

// ParseDur parses a duration with an optional leading "<n>d" day part.
func ParseDur(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	var days time.Duration
	if i := strings.Index(s, "d"); i > 0 {
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return 0, fmt.Errorf("duration %q: %w", s, err)
		}
		days, s = time.Duration(n)*24*time.Hour, s[i+1:]
		if s == "" {
			return days, nil
		}
	}
	rest, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("duration %q: %w", s, err)
	}
	return days + rest, nil
}

// LoadScenario reads and checks a scenario file (and the base it extends).
func LoadScenario(path string) (*Scenario, error) {
	sc, err := loadScenario(path, 0)
	if err != nil {
		return nil, err
	}
	return sc, sc.check(path)
}

func decodeStrict(n *yaml.Node, out any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(out)
}

func loadScenario(path string, depth int) (*Scenario, error) {
	if depth > 3 {
		return nil, fmt.Errorf("%s: extends nests too deep", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a mapping", path)
	}
	root := doc.Content[0]
	var head struct {
		Extends string `yaml:"extends"`
	}
	_ = root.Decode(&head)
	if head.Extends == "" {
		var sc Scenario
		if err := decodeStrict(root, &sc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return &sc, nil
	}
	sc, err := loadScenario(filepath.Join(filepath.Dir(path), head.Extends), depth+1)
	if err != nil {
		return nil, err
	}
	// The pack: partners and vendors merge onto the base's entries; everything else replaces.
	top := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		switch k.Value {
		case "extends":
		case "partners", "vendors":
			if v.Kind != yaml.SequenceNode {
				return nil, fmt.Errorf("%s: %s must be a list", path, k.Value)
			}
			for _, item := range v.Content {
				var id struct {
					Account string `yaml:"account"`
					Name    string `yaml:"name"`
				}
				_ = item.Decode(&id)
				if err := sc.mergeEntry(k.Value, cmp.Or(id.Account, id.Name), item); err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
			}
		default:
			top.Content = append(top.Content, k, v)
		}
	}
	if err := decodeStrict(top, sc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sc.Extends = ""
	return sc, nil
}

// mergeEntry decodes a pack's partner or vendor entry onto the base's entry of the same id.
func (sc *Scenario) mergeEntry(list, id string, n *yaml.Node) error {
	switch list {
	case "partners":
		for i := range sc.Partners {
			if sc.Partners[i].Account == id {
				return decodeStrict(n, &sc.Partners[i])
			}
		}
	case "vendors":
		for i := range sc.Vendors {
			if sc.Vendors[i].Name == id {
				return decodeStrict(n, &sc.Vendors[i])
			}
		}
	}
	return fmt.Errorf("%s: %q is not in the base scenario (a pack re-tunes the world's cast; it cannot add to it)", list, id)
}

// SaveScenario writes the scenario, resolved (no extends), for the world's containers.
func SaveScenario(sc *Scenario, path string) error {
	b, err := yaml.Marshal(sc)
	if err != nil {
		return err
	}
	head := []byte("# The world's active scenario, resolved from its pack by `keyrot-world scenario` (world.sh seed).\n" +
		"# Do not edit: edit world/scenario.yaml or world/scenarios/*.yaml.\n")
	return os.WriteFile(path, append(head, b...), 0o644)
}

// MarshalYAML writes a Dur the way ParseDur reads it.
func (d Dur) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

func (sc *Scenario) check(path string) error {
	if sc.SimStart != "" {
		if _, err := time.Parse(time.RFC3339, sc.SimStart); err != nil {
			return fmt.Errorf("%s: sim_start: %w", path, err)
		}
	}
	if sc.RunDays < 0 {
		return fmt.Errorf("%s: run_days must not be negative", path)
	}
	if err := sc.checkChaos(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return sc.checkCast(path)
}

func (sc *Scenario) checkCast(path string) error {
	if sc.TimeScale < 1 {
		sc.TimeScale = 1
	}
	seen := map[string]bool{}
	for _, p := range sc.Partners {
		if p.Account == "" || seen[p.Account] {
			return fmt.Errorf("%s: partner account %q missing or duplicated", path, p.Account)
		}
		seen[p.Account] = true
		if err := p.BusinessHours.Validate(); err != nil {
			return fmt.Errorf("%s: %s: %w", path, p.Account, err)
		}
		if len(p.Servers) == 0 {
			return fmt.Errorf("%s: %s: needs at least one server", path, p.Account)
		}
		for _, s := range p.Servers {
			if s.Name == "" || s.Key == "" || s.Every <= 0 {
				return fmt.Errorf("%s: %s: every server needs name, key and every", path, p.Account)
			}
		}
		for _, f := range p.ChangeFreeze {
			if _, err := time.Parse(time.DateOnly, f.From); err != nil {
				return fmt.Errorf("%s: %s: freeze from: %w", path, p.Account, err)
			}
			if _, err := time.Parse(time.DateOnly, f.To); err != nil {
				return fmt.Errorf("%s: %s: freeze to: %w", path, p.Account, err)
			}
		}
	}
	for _, v := range sc.Vendors {
		if v.Name == "" || seen["vendor:"+v.Name] || v.Account == "" || v.SFTPPort == 0 || v.AdminPort == 0 || v.JobEvery <= 0 {
			return fmt.Errorf("%s: vendor %q needs a unique name, account, sftp_port, admin_port and job_every", path, v.Name)
		}
		seen["vendor:"+v.Name] = true
		if err := v.BusinessHours.Validate(); err != nil {
			return fmt.Errorf("%s: vendor %s: %w", path, v.Name, err)
		}
		if v.StartKey.Type != "ed25519" && v.StartKey.Type != "rsa" {
			return fmt.Errorf("%s: vendor %s: start_key type must be ed25519 or rsa", path, v.Name)
		}
	}
	return nil
}

// Persona returns the persona for an account.
func (sc *Scenario) Persona(account string) (Persona, bool) {
	for _, p := range sc.Partners {
		if p.Account == account {
			return p, true
		}
	}
	return Persona{}, false
}

// frozen reports whether t (sim) falls in a change freeze.
func (p Persona) frozen(t time.Time) (bool, time.Time) {
	day := t.UTC().Format(time.DateOnly)
	for _, f := range p.ChangeFreeze {
		if day >= f.From && day <= f.To {
			end, _ := time.Parse(time.DateOnly, f.To)
			return true, end.Add(24 * time.Hour)
		}
	}
	return false, time.Time{}
}

// workTime moves t forward to the next moment the partner's people are at work: inside
// business hours and outside any change freeze.
func (p Persona) workTime(t time.Time) time.Time {
	for i := 0; i < 400; i++ {
		if f, until := p.frozen(t); f {
			t = until
			continue
		}
		if p.BusinessHours.IsZero() {
			return t
		}
		if ok, _ := p.BusinessHours.Allows(t); ok {
			return t
		}
		start, _, err := p.BusinessHours.NextOpening(t)
		if err != nil || !start.After(t) {
			return t
		}
		t = start
	}
	return t
}
