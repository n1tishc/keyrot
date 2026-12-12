package inventory

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
)

// Gateway is an MFT server WE operate that trading partners log in to (the inbound direction:
// partner -> our SecureTransport-style gateway). Unlike an Endpoint, keyrot does not hold the
// private keys here: each partner owns its key pair, and the gateway stores only their public
// keys in its own database, behind its admin API.
type Gateway struct {
	Name string `yaml:"name"`
	// Product selects the admin API dialect. Only "sftpgo" is implemented.
	Product string `yaml:"product"`
	// APIURL is the base URL of the admin REST API, e.g. http://127.0.0.1:8400.
	APIURL string `yaml:"api_url"`
	// APIKeyFile holds the admin API key (0600). keyrot never stores it anywhere else.
	APIKeyFile string `yaml:"api_key_file"`
	// LoginLog is the gateway's log file (JSON lines), as shipped to the SIEM. It is how keyrot
	// learns which key each partner actually logged in with. Optional.
	LoginLog string `yaml:"login_log"`
	// SFTPHost/SFTPPort is where partners connect (informational; printed in tickets).
	SFTPHost string `yaml:"sftp_host"`
	SFTPPort int    `yaml:"sftp_port"`
	// DeskURL is the ticket desk through which key changes are agreed with partners
	// (keyrot campaign). Optional for scan and audit.
	DeskURL string `yaml:"desk_url"`
	// Campaign tunes inbound key-change campaigns on this gateway (all in sim days in a world).
	Campaign CampaignSettings `yaml:"campaign"`
	// Partners are the accounts on the gateway that the EDT team owns. An account on the gateway
	// that is not listed here is reported as UNMANAGED_ACCOUNT.
	Partners []Partner `yaml:"partners"`
}

// Partner is one trading partner's account on a gateway.
type Partner struct {
	Account string `yaml:"account"`
	Partner string `yaml:"partner"`
	Contact string `yaml:"contact"`
	// NoticeDays overrides policy.vendor_notice_days for this partner.
	NoticeDays int `yaml:"notice_days"`
}

// CampaignSettings: how long keyrot waits, and for what, during an inbound key change.
type CampaignSettings struct {
	// QuietDays: an old key must be unseen in the gateway log at least this long (and three
	// times its own longest gap between uses) before it is removed. It must be longer than the
	// longest schedule any partner system runs on: a monthly job needs more than 31.
	QuietDays         int `yaml:"quiet_days"`
	RemindAfterDays   int `yaml:"remind_after_days"`   // partner silent: reminder
	EscalateAfterDays int `yaml:"escalate_after_days"` // partner silent: escalation
	StuckAfterDays    int `yaml:"stuck_after_days"`    // partner silent: STUCK, for a person
	VerifyHours       int `yaml:"verify_hours"`        // after removal: watch for failures this long
}

// DefaultCampaign is applied to any campaign field left empty.
var DefaultCampaign = CampaignSettings{QuietDays: 35, RemindAfterDays: 3, EscalateAfterDays: 7, StuckAfterDays: 21, VerifyHours: 24}

// Gateway products.
const ProductSFTPGo = "sftpgo"

// SFTPAddr returns host:port partners connect to.
func (g Gateway) SFTPAddr() string { return net.JoinHostPort(g.SFTPHost, strconv.Itoa(g.SFTPPort)) }

// Partner looks up a partner by account name.
func (g Gateway) Partner(account string) (Partner, bool) {
	for _, p := range g.Partners {
		if p.Account == account {
			return p, true
		}
	}
	return Partner{}, false
}

// Gateway looks up a gateway by name.
func (inv *Inventory) Gateway(name string) (Gateway, error) {
	for _, g := range inv.Gateways {
		if g.Name == name {
			return g, nil
		}
	}
	return Gateway{}, fmt.Errorf("gateway %q not found in inventory", name)
}

func (g *Gateway) applyDefaults() {
	if g.Product == "" {
		g.Product = ProductSFTPGo
	}
	if g.SFTPPort == 0 {
		g.SFTPPort = 22
	}
	g.Campaign.applyDefaults()
}

func (c *CampaignSettings) applyDefaults() {
	d := DefaultCampaign
	for _, f := range []struct {
		v   *int
		def int
	}{{&c.QuietDays, d.QuietDays}, {&c.RemindAfterDays, d.RemindAfterDays},
		{&c.EscalateAfterDays, d.EscalateAfterDays}, {&c.StuckAfterDays, d.StuckAfterDays}, {&c.VerifyHours, d.VerifyHours}} {
		if *f.v == 0 {
			*f.v = f.def
		}
	}
}

func (c CampaignSettings) validate() error {
	if c.QuietDays < 1 || c.RemindAfterDays < 1 || c.EscalateAfterDays <= c.RemindAfterDays || c.StuckAfterDays <= c.EscalateAfterDays || c.VerifyHours < 1 {
		return errors.New("need quiet_days >= 1 and remind < escalate < stuck days")
	}
	return nil
}

func (g Gateway) validate(i int) []error {
	where := fmt.Sprintf("gateways[%d]", i)
	if g.Name != "" {
		where = fmt.Sprintf("gateway %q", g.Name)
	}
	var errs []error
	if g.Name == "" {
		errs = append(errs, fmt.Errorf("%s: name is required", where))
	}
	if g.Product != ProductSFTPGo {
		errs = append(errs, fmt.Errorf("%s: unknown product %q (sftpgo)", where, g.Product))
	}
	if u, err := url.Parse(g.APIURL); g.APIURL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, fmt.Errorf("%s: api_url must be an http(s) URL", where))
	}
	if g.APIKeyFile == "" {
		errs = append(errs, fmt.Errorf("%s: api_key_file is required", where))
	}
	if g.SFTPPort < 1 || g.SFTPPort > 65535 {
		errs = append(errs, fmt.Errorf("%s: sftp_port %d out of range", where, g.SFTPPort))
	}
	if g.DeskURL != "" {
		if u, err := url.Parse(g.DeskURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s: desk_url must be an http(s) URL", where))
		}
	}
	if err := g.Campaign.validate(); err != nil {
		errs = append(errs, fmt.Errorf("%s: campaign: %w", where, err))
	}
	seen := map[string]bool{}
	for j, p := range g.Partners {
		if p.Account == "" {
			errs = append(errs, fmt.Errorf("%s: partners[%d]: account is required", where, j))
			continue
		}
		if seen[p.Account] {
			errs = append(errs, fmt.Errorf("%s: partner account %q listed twice", where, p.Account))
		}
		seen[p.Account] = true
	}
	return errs
}

// validateGateways checks every gateway and that gateway names don't collide.
func (inv *Inventory) validateGateways() error {
	var errs []error
	seen := map[string]bool{}
	for i, g := range inv.Gateways {
		errs = append(errs, g.validate(i)...)
		if g.Name != "" && seen[g.Name] {
			errs = append(errs, fmt.Errorf("gateway %q: duplicate name", g.Name))
		}
		seen[g.Name] = true
	}
	return errors.Join(errs...)
}
