package sftpgo

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// Lister is the part of the API an inspection needs (satisfied by *Client).
type Lister interface {
	ListUsers(ctx context.Context) ([]User, error)
}

// Account is what an inspection learned about one account on the gateway.
type Account struct {
	Gateway       string         `json:"gateway"`
	Account       string         `json:"account"`
	Partner       string         `json:"partner,omitempty"`
	Contact       string         `json:"contact,omitempty"`
	InInventory   bool           `json:"in_inventory"`
	OnGateway     bool           `json:"on_gateway"`
	Enabled       bool           `json:"enabled"`
	PasswordLogin bool           `json:"password_login_allowed"`
	LastLogin     *time.Time     `json:"last_login,omitempty"`
	AllowedIP     []string       `json:"allowed_ip,omitempty"` // where the partner may connect from
	Defender      []DefenderHost `json:"defender,omitempty"`   // defender entries for those addresses
	Keys          []AccountKey   `json:"keys"`
	Error         string         `json:"error,omitempty"`
}

// AccountKey is one public key on an account, with its age and what the logs say about it.
type AccountKey struct {
	Index       int             `json:"index"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	Type        string          `json:"type,omitempty"`
	Bits        int             `json:"bits,omitempty"`
	Comment     string          `json:"comment,omitempty"`
	Added       time.Time       `json:"added"`
	AgeSource   audit.AgeSource `json:"age_source"`
	Ref         string          `json:"ref,omitempty"`
	LastUsed    *time.Time      `json:"last_used,omitempty"`
	Logins      int             `json:"logins"`
	ParseError  string          `json:"parse_error,omitempty"`
}

// FirstSeenFunc returns when keyrot first observed a key (zero if never).
type FirstSeenFunc func(account, fingerprint string) time.Time

// Inspect lists every account on the gateway and joins it with the inventory and the login
// telemetry. Accounts come back in inventory order, then unmanaged ones by name.
func Inspect(ctx context.Context, api Lister, gw inventory.Gateway, usage map[string]map[string]Usage, firstSeen FirstSeenFunc, now time.Time) ([]Account, error) {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]User{}
	for _, u := range users {
		byName[u.Username] = u
	}
	var out []Account
	for _, p := range gw.Partners {
		a := Account{Gateway: gw.Name, Account: p.Account, Partner: p.Partner, Contact: p.Contact, InInventory: true, Keys: []AccountKey{}}
		if u, ok := byName[p.Account]; ok {
			fill(&a, u, usage[p.Account], firstSeen, now)
		}
		out = append(out, a)
	}
	var extra []string
	for name := range byName {
		if _, ok := gw.Partner(name); !ok {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		a := Account{Gateway: gw.Name, Account: name, Keys: []AccountKey{}}
		fill(&a, byName[name], usage[name], firstSeen, now)
		out = append(out, a)
	}
	return out, nil
}

func fill(a *Account, u User, usage map[string]Usage, firstSeen FirstSeenFunc, now time.Time) {
	a.OnGateway = true
	a.Enabled = u.Status == 1
	a.PasswordLogin = u.PasswordLoginAllowed()
	a.AllowedIP = u.AllowedIP
	if !u.LastLogin.IsZero() {
		t := u.LastLogin
		a.LastLogin = &t
	}
	reg, _ := u.Registry()
	for _, k := range u.Keys() {
		ak := AccountKey{Index: k.Index, ParseError: k.ParseError}
		if k.ParseError == "" {
			ak.Fingerprint, ak.Type, ak.Bits, ak.Comment = k.Fingerprint, k.Type, k.Bits, k.Comment
			ak.Added, ak.AgeSource = keyAge(k, reg, a.Account, firstSeen, now)
			ak.Ref = reg[k.Fingerprint].Ref
			if us, ok := usage[k.Fingerprint]; ok {
				t := us.LastUsed
				ak.LastUsed, ak.Logins = &t, us.Logins
			}
		}
		a.Keys = append(a.Keys, ak)
	}
}

// keyAge picks the best evidence of when a key was added: the gateway-side registry record,
// then a created= tag in the comment (partner-controlled, so second), then keyrot's first
// sighting (a lower bound on age), then now.
func keyAge(k Key, reg map[string]KeyRecord, account string, firstSeen FirstSeenFunc, now time.Time) (time.Time, audit.AgeSource) {
	if r, ok := reg[k.Fingerprint]; ok && !r.Added.IsZero() {
		return r.Added.UTC(), audit.AgeFromRegistry
	}
	if t, ok := sshx.CreatedFromComment(k.Comment); ok {
		return t, audit.AgeFromComment
	}
	if firstSeen != nil {
		if t := firstSeen(account, k.Fingerprint); !t.IsZero() {
			return t, audit.AgeFromFirstSeen
		}
	}
	return now.UTC(), audit.AgeFromFirstSeen
}

// AttachDefender joins the gateway's defender entries to the accounts whose allow-listed
// addresses they fall in. A partner reaches the gateway only from its own IPs, so a score on one
// of them is that partner failing to log in - the gateway's info-level log records successes
// only, so this is where failures show.
func AttachDefender(accts []Account, hosts []DefenderHost) {
	for i := range accts {
		var nets []*net.IPNet
		for _, c := range accts[i].AllowedIP {
			if !strings.Contains(c, "/") {
				c += "/32"
			}
			if _, n, err := net.ParseCIDR(c); err == nil {
				nets = append(nets, n)
			}
		}
		for _, h := range hosts {
			ip := net.ParseIP(h.IP)
			if ip == nil {
				continue
			}
			for _, n := range nets {
				if n.Contains(ip) {
					accts[i].Defender = append(accts[i].Defender, h)
					break
				}
			}
		}
	}
}

// Banned reports whether any of the account's addresses is banned.
func (a Account) Banned() bool {
	return slices.ContainsFunc(a.Defender, func(h DefenderHost) bool { return h.Banned() })
}

// DefenderScore is the highest defender score among the account's addresses.
func (a Account) DefenderScore() int {
	m := 0
	for _, h := range a.Defender {
		m = max(m, h.Score)
	}
	return m
}

// Endpoint names an account in findings: "<gateway>/<account>".
func Endpoint(gw, account string) string { return gw + "/" + account }

// Evaluate applies the key policy (the same engine as `keyrot audit`) to every partner key and
// adds the gateway's account-level rules.
func Evaluate(p inventory.Policy, now time.Time, accounts []Account) []audit.Finding {
	var obs []audit.EndpointObservation
	var out []audit.Finding
	for _, a := range accounts {
		ep := Endpoint(a.Gateway, a.Account)
		f := func(sev audit.Severity, code audit.Code, detail, fix string) {
			out = append(out, audit.Finding{Severity: sev, Code: code, Endpoint: ep, Account: a.Account, Detail: detail, Remediation: fix})
		}
		if a.Error != "" {
			f(audit.SeverityError, audit.ScanFailed, a.Error, "check the gateway API URL and API key")
			continue
		}
		if !a.OnGateway {
			f(audit.SeverityError, audit.MissingAccount,
				fmt.Sprintf("partner %s is in the inventory but has no account on the gateway", a.Partner),
				"create the account (onboarding) or remove the partner from the inventory (offboarding)")
			continue
		}
		if !a.InInventory {
			f(audit.SeverityError, audit.UnmanagedAccount,
				fmt.Sprintf("account %q exists on the gateway (%d key(s), %s) but no partner in the inventory owns it", a.Account, len(a.Keys), enabledWord(a.Enabled)),
				"find the owner: add it to the inventory, or disable and delete it (left over from onboarding or a departed partner?)")
		}
		for _, h := range a.Defender {
			if h.Banned() {
				f(audit.SeverityError, audit.PartnerBanned,
					fmt.Sprintf("the gateway's defender has banned %s until %s: every login from this partner is refused, even with a valid key", h.IP, h.BannedTo),
					"find why its logins failed (a removed key still in use?); fix that first, then lift the ban in the gateway (Defender) once the partner is on a working key")
			} else if h.Score > 0 {
				f(audit.SeverityWarning, audit.LoginFailures,
					fmt.Sprintf("failed logins from %s: defender score %d (a ban follows at the gateway's threshold)", h.IP, h.Score),
					"check which key the partner's servers present; a server may still use a key that was removed")
			}
		}
		if a.PasswordLogin && a.Enabled {
			f(audit.SeverityError, audit.PasswordLogin,
				"the account may log in with a password over SFTP; partner accounts must be key-only",
				"deny the password and keyboard-interactive login methods on the account")
		}
		o := audit.EndpointObservation{Endpoint: ep, Account: a.Account}
		for _, k := range a.Keys {
			ko := audit.KeyObservation{Line: k.Index, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits,
				Comment: k.Comment, Created: k.Added, AgeSource: k.AgeSource, Managed: true, ParseError: k.ParseError}
			o.Keys = append(o.Keys, ko)
		}
		obs = append(obs, o)
	}
	for _, fd := range audit.Evaluate(p, now, obs) {
		switch fd.Code {
		case audit.KeyTooOld, audit.RotationDue, audit.WeakAlgorithm, audit.WeakKeySize:
			fd.Remediation = "ask the partner for a new ed25519 public key; add it alongside the old one and remove the old one only once the logs show it is no longer used"
		case audit.DuplicateKey:
			fd.Detail = strings.Replace(fd.Detail, "one compromise exposes every vendor that trusts it", "one leaked private key opens every one of these accounts", 1)
			fd.Remediation = "the same partner key opens more than one account: ask the partner for a distinct key per account"
		case audit.UnparseableKey:
			fd.Remediation = "remove the malformed entry from the account's public keys (a key pasted from an email with a line break?)"
		}
		out = append(out, fd)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.Severity != b.Severity {
			return a.Severity == audit.SeverityError
		}
		return slices.Index(audit.AllCodes, a.Code) < slices.Index(audit.AllCodes, b.Code)
	})
	return out
}

func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}
