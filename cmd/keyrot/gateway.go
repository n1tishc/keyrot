package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
)

// The inbound direction: trading partners log in to an MFT gateway WE operate (an SFTPGo server
// standing in for Axway SecureTransport). Partners own their private keys; keyrot only sees the
// public keys on the gateway (admin API) and which key each login used (the gateway's log).

func newGatewayCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Inbound: partner accounts and keys on the MFT gateway we operate",
		Long: `gateway works on the inbound side: trading partners logging in to our MFT gateway.

Partners hold their own private keys, so keyrot cannot rotate them by itself. It reads the
public keys on every partner account through the gateway's admin API, and reads the gateway's
login log to see which key each partner actually logs in with.`,
	}
	cmd.AddCommand(newGatewayScanCmd(g), newGatewayAuditCmd(g))
	return cmd
}

type gatewayScan struct {
	Gateway   string           `json:"gateway"`
	TimeScale float64          `json:"time_scale"` // 1 = real time; else times are sim time
	Product   string           `json:"product"`
	APIURL    string           `json:"api_url"`
	SFTPAddr  string           `json:"sftp_addr"`
	ScannedAt time.Time        `json:"scanned_at"`
	Logins    int              `json:"logins_in_log"`
	LoginLog  string           `json:"login_log,omitempty"`
	Accounts  []sftpgo.Account `json:"accounts"`
	Error     string           `json:"error,omitempty"`
}

func selectGateways(inv *inventory.Inventory, name string) ([]inventory.Gateway, error) {
	if name != "" {
		gw, err := inv.Gateway(name)
		return []inventory.Gateway{gw}, err
	}
	if len(inv.Gateways) == 0 {
		return nil, fmt.Errorf("the inventory has no gateways (inbound partner MFT servers)")
	}
	return inv.Gateways, nil
}

// worldClock is the inventory's sim clock, or real time when it has none.
func worldClock(inv *inventory.Inventory) (*simclock.Clock, error) {
	if inv.Settings.SimClock == "" {
		return simclock.Real(), nil
	}
	return simclock.Load(inv.Path(inv.Settings.SimClock))
}

// scanGateways inspects each gateway and records what it saw in the inventory DB. All times in
// the result are on clock (sim time in the world): the gateway's own timestamps are real time
// and are converted here, in one place.
func scanGateways(ctx context.Context, inv *inventory.Inventory, store *inventory.Store, gws []inventory.Gateway, clock *simclock.Clock) []gatewayScan {
	var out []gatewayScan
	for _, gw := range gws {
		now := clock.Now()
		s := gatewayScan{Gateway: gw.Name, TimeScale: clock.Scale, Product: gw.Product, APIURL: gw.APIURL, SFTPAddr: gw.SFTPAddr(), ScannedAt: now, Accounts: []sftpgo.Account{}}
		key, err := sftpgo.LoadAPIKey(inv.Path(gw.APIKeyFile))
		if err != nil {
			s.Error = err.Error()
			out = append(out, s)
			continue
		}
		var usage map[string]map[string]sftpgo.Usage
		if gw.LoginLog != "" {
			s.LoginLog = gw.LoginLog
			logins, err := sftpgo.ReadLogins(inv.Path(gw.LoginLog))
			if err != nil {
				s.Error = "read login log: " + err.Error()
				out = append(out, s)
				continue
			}
			s.Logins = len(logins)
			for i := range logins {
				logins[i].Time = clock.ToSim(logins[i].Time)
			}
			usage = sftpgo.KeyUsage(logins)
		}
		firstSeen := func(account, fp string) time.Time {
			t, _ := store.FirstSeen(ctx, sftpgo.Endpoint(gw.Name, account), account, fp)
			return t
		}
		api := sftpgo.New(gw.APIURL, key)
		accts, err := sftpgo.Inspect(ctx, api, gw, usage, firstSeen, now)
		if err != nil {
			s.Error = err.Error()
			out = append(out, s)
			continue
		}
		hosts, err := api.DefenderHosts(ctx)
		if err != nil {
			s.Error = "defender: " + err.Error()
			out = append(out, s)
			continue
		}
		for i := range hosts { // ban expiry: real time on the gateway, sim time for us
			if !hosts[i].BanTime.IsZero() {
				hosts[i].BanTime = clock.ToSim(hosts[i].BanTime)
				hosts[i].BannedTo = hosts[i].BanTime.Format(time.RFC3339)
			}
		}
		sftpgo.AttachDefender(accts, hosts)
		for i := range accts {
			if accts[i].LastLogin != nil {
				t := clock.ToSim(*accts[i].LastLogin)
				accts[i].LastLogin = &t
			}
		}
		s.Accounts = accts
		for _, a := range accts {
			if !a.OnGateway {
				continue
			}
			var obs []inventory.ObservedKey
			for _, k := range a.Keys {
				if k.ParseError == "" {
					obs = append(obs, inventory.ObservedKey{Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment})
				}
			}
			_ = store.RecordScan(ctx, sftpgo.Endpoint(gw.Name, a.Account), a.Account, now, obs, nil)
		}
		out = append(out, s)
	}
	return out
}

func newGatewayScanCmd(g *globalOpts) *cobra.Command {
	var name string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "List every partner account on the gateway, its keys, their age and when each was last used",
		Example: `  keyrot -i world/inventory.yaml gateway scan
  keyrot -i world/inventory.yaml gateway scan --json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadGatewayInventory()
			if err != nil {
				return err
			}
			gws, err := selectGateways(inv, name)
			if err != nil {
				return err
			}
			store, err := openStore(inv)
			if err != nil {
				return err
			}
			defer store.Close()
			clock, err := worldClock(inv)
			if err != nil {
				return err
			}
			scans := scanGateways(cmd.Context(), inv, store, gws, clock)
			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				if err := enc.Encode(scans); err != nil {
					return err
				}
			} else {
				for i, s := range scans {
					if i > 0 {
						fmt.Fprintln(w)
					}
					printGatewayScan(w, s)
				}
			}
			for _, s := range scans {
				if s.Error != "" {
					return &exitError{code: 1, err: fmt.Errorf("gateway %s could not be scanned", s.Gateway)}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "gateway", "", "gateway name from the inventory (default: all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func printGatewayScan(w io.Writer, s gatewayScan) {
	fmt.Fprintf(w, "%s  [%s]  partners connect to sftp://%s  admin API %s\n", s.Gateway, s.Product, s.SFTPAddr, s.APIURL)
	if s.TimeScale > 1 {
		fmt.Fprintf(w, "  sim time %s (x%.0f): every time below is sim time\n", s.ScannedAt.Format("2006-01-02 Mon 15:04"), s.TimeScale)
	}
	if s.Error != "" {
		fmt.Fprintf(w, "  ERROR: %s\n", s.Error)
		return
	}
	nkeys := 0
	for _, a := range s.Accounts {
		nkeys += len(a.Keys)
	}
	telemetry := "no login log configured"
	if s.LoginLog != "" {
		telemetry = fmt.Sprintf("%d login(s) in %s", s.Logins, s.LoginLog)
	}
	fmt.Fprintf(w, "  %d account(s), %d key(s); telemetry: %s\n\n", len(s.Accounts), nkeys, telemetry)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  ACCOUNT\tPARTNER\tSTATE\t#\tTYPE\tBITS\tADDED\tLAST USED\tFINGERPRINT\tCOMMENT")
	for _, a := range s.Accounts {
		partner := a.Partner
		if !a.InInventory {
			partner = "(not in inventory)"
		}
		state := "enabled"
		switch {
		case !a.OnGateway:
			state = "MISSING"
		case !a.Enabled:
			state = "disabled"
		case a.Banned():
			state = "BANNED"
		case a.PasswordLogin:
			state = "enabled+pw"
		}
		if sc := a.DefenderScore(); sc > 0 && !a.Banned() {
			state += fmt.Sprintf(" fail:%d", sc)
		}
		if len(a.Keys) == 0 {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t-\t\t\t\t\t(no keys)\t\n", a.Account, partner, state)
			continue
		}
		for i, k := range a.Keys {
			acct, pt, st := a.Account, partner, state
			if i > 0 {
				acct, pt, st = "", "", ""
			}
			if k.ParseError != "" {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t?\t?\t\t\t(unparseable)\t%s\n", acct, pt, st, k.Index, k.ParseError)
				continue
			}
			added := k.Added.Format(time.DateOnly)
			if k.AgeSource != audit.AgeFromRegistry {
				added += " (" + string(k.AgeSource) + ")"
			}
			last := "never seen"
			if k.LastUsed != nil {
				last = fmt.Sprintf("%s (%d)", k.LastUsed.Format("2006-01-02 15:04"), k.Logins)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%s\t%d\t%s\t%s\t%s\t%s\n", acct, pt, st, k.Index, shortType(k.Type), k.Bits, added, last, shortFP(k.Fingerprint), k.Comment)
		}
	}
	_ = tw.Flush()
}

func shortType(t string) string {
	switch t {
	case "ssh-ed25519":
		return "ed25519"
	case "ssh-rsa":
		return "rsa"
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return "ecdsa"
	}
	return t
}

func newGatewayAuditCmd(g *globalOpts) *cobra.Command {
	var name string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Check partner accounts and keys on the gateway against policy (exit 2 on violations)",
		Long: `audit applies the key policy to every partner key on the gateway and adds the account rules:

  UNMANAGED_ACCOUNT               account on the gateway that no partner in the inventory owns
  MISSING_ACCOUNT                 partner in the inventory has no account on the gateway
  PASSWORD_LOGIN                  partner account may log in with a password (policy: keys only)
  PARTNER_BANNED / LOGIN_FAILURES the gateway's defender banned / scored the partner's IP
  WEAK_ALGORITHM / WEAK_KEY_SIZE  key type not allowed, or RSA below min_rsa_bits
  KEY_TOO_OLD / ROTATION_DUE      age from the date the key was registered on the gateway,
                                  else a created= tag, else the first time keyrot saw it
  DUPLICATE_KEY                   the same partner key opens more than one account

Exit codes: 0 = clean (warnings allowed), 1 = keyrot error, 2 = policy violations.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadGatewayInventory()
			if err != nil {
				return err
			}
			gws, err := selectGateways(inv, name)
			if err != nil {
				return err
			}
			store, err := openStore(inv)
			if err != nil {
				return err
			}
			defer store.Close()
			clock, err := worldClock(inv)
			if err != nil {
				return err
			}
			now := clock.Now()
			var accts []sftpgo.Account
			for _, s := range scanGateways(cmd.Context(), inv, store, gws, clock) {
				if s.Error != "" {
					accts = append(accts, sftpgo.Account{Gateway: s.Gateway, Account: "*", Error: s.Error})
					continue
				}
				accts = append(accts, s.Accounts...)
			}
			findings := sftpgo.Evaluate(inv.Policy, now, accts)
			nkeys := 0
			for _, a := range accts {
				nkeys += len(a.Keys)
			}
			out := auditOutput{GeneratedAt: now, Policy: inv.Policy, Endpoints: len(accts), Keys: nkeys,
				Summary: audit.CountByCode(findings), Findings: findings}
			if out.Findings == nil {
				out.Findings = []audit.Finding{}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(out); err != nil {
					return err
				}
			} else {
				printAudit(cmd.OutOrStdout(), out)
			}
			if audit.HasErrors(findings) {
				return &exitError{code: exitViolations, err: fmt.Errorf("")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "gateway", "", "gateway name from the inventory (default: all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}
