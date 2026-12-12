package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/campaign"
	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sftpgo"
	"github.com/n1tishc/keyrot/internal/simclock"
	"github.com/n1tishc/keyrot/internal/sshx"
)

func newCampaignCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "campaign",
		Short: "Inbound: change partners' login keys on our gateway, by ticket, proven by the gateway's logs",
		Long: `campaign changes the keys trading partners use to log in to our MFT gateway.

Partners own their key pairs, so keyrot cannot simply rotate them. For each partner it:
  1. asks for a new public key on the partner ticket desk;
  2. checks what arrives (one line, allowed type and size, not reused) and says why if not;
  3. adds the new key NEXT TO the old one through the gateway's admin API;
  4. waits until the gateway's own login log shows the partner using the new key;
  5. gives notice, then removes each old key only once it is PROVABLY unused: unseen for
     campaign.quiet_days and three times its own rhythm, with the log covering all of it;
  6. watches for login failures from the partner's IP and puts the old keys back if any appear.

Silent partners get a reminder, then an escalation, then are flagged STUCK for a person.
A partner's question waits for a person (keyrot campaign reply): keyrot never vouches for itself.`,
	}
	cmd.AddCommand(newCampaignStartCmd(g), newCampaignRunCmd(g), newCampaignStatusCmd(g), newCampaignReplyCmd(g), newCampaignResumeCmd(g))
	return cmd
}

// campaignEnv is an engine on the inventory's gateways that have a ticket desk.
type campaignEnv struct {
	inv    *inventory.Inventory
	store  *inventory.Store
	clock  *simclock.Clock
	engine *campaign.Engine
	gws    map[string]inventory.Gateway
}

func (c *campaignEnv) Close() { c.store.Close() }

func openCampaign(ctx context.Context, g *globalOpts, out io.Writer) (*campaignEnv, error) {
	inv, err := g.loadGatewayInventory()
	if err != nil {
		return nil, err
	}
	clock, err := worldClock(inv)
	if err != nil {
		return nil, err
	}
	env := &campaignEnv{inv: inv, clock: clock, gws: map[string]inventory.Gateway{}}
	var targets []campaign.Target
	for _, gw := range inv.Gateways {
		if gw.DeskURL == "" {
			continue
		}
		key, err := sftpgo.LoadAPIKey(inv.Path(gw.APIKeyFile))
		if err != nil {
			return nil, fmt.Errorf("gateway %s: %w", gw.Name, err)
		}
		t := campaign.Target{Name: gw.Name, API: sftpgo.New(gw.APIURL, key), Desk: desk.NewClient(gw.DeskURL, desk.UserEDT),
			Policy: gatewayPolicy(inv, gw),
			Partner: func(acct string) (string, bool) {
				p, ok := gw.Partner(acct)
				return p.Partner, ok
			}}
		if gw.LoginLog != "" {
			t.LogPath = inv.Path(gw.LoginLog)
		}
		targets = append(targets, t)
		env.gws[gw.Name] = gw
	}
	vendors := vendorTargets(g, inv)
	if len(targets) == 0 && len(vendors) == 0 {
		return nil, fmt.Errorf("no gateway with a desk_url and no vendor-managed endpoint in the inventory: campaigns run through a ticket desk")
	}
	if env.store, err = openStore(inv); err != nil {
		return nil, err
	}
	if env.engine, err = campaign.NewEngine(ctx, env.store.DB(), clock, targets, out); err != nil {
		env.store.Close()
		return nil, err
	}
	env.engine.AddVendors(vendors)
	return env, nil
}

// vendorTargets: our accounts on vendors' servers (backend: vendor). keyrot's own logins there
// go through the same egress as our jobs (the endpoint's host:port) and check the vendor's host
// key against our known_hosts.
func vendorTargets(g *globalOpts, inv *inventory.Inventory) []campaign.VendorTarget {
	var out []campaign.VendorTarget
	day := 24 * time.Hour
	for _, e := range inv.Endpoints {
		if !e.IsVendorManaged() {
			continue
		}
		vm, c := e.VendorManaged, e.VendorManaged.Campaign
		out = append(out, campaign.VendorTarget{Endpoint: e.Name, Vendor: e.Vendor, Account: e.Account,
			Desk: desk.NewClient(vm.DeskURL, desk.UserEDT), KeysDir: inv.KeysDir(), TransferLog: inv.Path(vm.TransferLog),
			Prober: rotate.SSHProber{Dial: func(ctx context.Context, s ssh.Signer) (*sshx.Client, error) { return g.dialWith(ctx, inv, e, s) }},
			Policy: campaign.OutPolicy{RemindAfter: time.Duration(c.RemindAfterDays) * day, EscalateAfter: time.Duration(c.EscalateAfterDays) * day,
				StuckAfter: time.Duration(c.StuckAfterDays) * day, Grace: time.Duration(c.VerifyHours) * time.Hour, RecheckOld: day,
				Budget: vm.FailureBudget, Window: time.Duration(vm.FailureWindowDays) * day,
				MinRSABits: inv.Policy.MinRSABits, AllowedTypes: slices.Clone(inv.Policy.AllowedKeyTypes), Contact: e.Contact}})
	}
	return out
}

func gatewayPolicy(inv *inventory.Inventory, gw inventory.Gateway) func(string) campaign.Policy {
	c, day := gw.Campaign, 24*time.Hour
	return func(acct string) campaign.Policy {
		p, _ := gw.Partner(acct)
		notice := p.NoticeDays
		if notice == 0 {
			notice = inv.Policy.VendorNoticeDays
		}
		types := slices.Clone(inv.Policy.AllowedKeyTypes)
		return campaign.Policy{
			Quiet: time.Duration(c.QuietDays) * day, Notice: time.Duration(notice) * day,
			RemindAfter: time.Duration(c.RemindAfterDays) * day, EscalateAfter: time.Duration(c.EscalateAfterDays) * day,
			StuckAfter: time.Duration(c.StuckAfterDays) * day, Verify: time.Duration(c.VerifyHours) * time.Hour,
			MinRSABits: inv.Policy.MinRSABits, AllowedTypes: types, Contact: p.Contact, SFTPAddr: gw.SFTPAddr(),
		}
	}
}

func (c *campaignEnv) gateway(name string) (string, error) {
	if name != "" {
		if _, ok := c.gws[name]; !ok {
			return "", fmt.Errorf("gateway %q has no desk_url (or is not in the inventory)", name)
		}
		return name, nil
	}
	if len(c.gws) > 1 {
		return "", fmt.Errorf("several gateways have a desk: choose one with --gateway")
	}
	for n := range c.gws {
		return n, nil
	}
	return "", nil
}

// dueCodes are the findings that make a partner key due for a change.
var dueCodes = []audit.Code{audit.KeyTooOld, audit.WeakKeySize, audit.WeakAlgorithm, audit.RotationDue, audit.DuplicateKey}

func newCampaignStartCmd(g *globalOpts) *cobra.Command {
	var gwName, reason string
	var accounts, endpoints []string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Open a key change for every partner whose key is due (or for --account), or of our key on --endpoint",
		Example: `  keyrot -i world/inventory.yaml campaign start --dry-run
  keyrot -i world/inventory.yaml campaign start
  keyrot -i world/inventory.yaml campaign start --account cobalt
  keyrot -i world/inventory.yaml campaign start --endpoint atlas --reason "RSA-2048, 900 days old"`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			env, err := openCampaign(ctx, g, cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer env.Close()
			if len(endpoints) > 0 {
				// Outbound: our key on vendors' servers.
				for _, ep := range endpoints {
					if dryRun {
						fmt.Fprintf(cmd.OutOrStdout(), "would start  vendor/%s: %s\n", ep, orNone(reason))
						continue
					}
					if _, err := env.engine.StartOut(ctx, ep, reason); err != nil {
						return err
					}
				}
				return nil
			}
			name, err := env.gateway(gwName)
			if err != nil {
				return err
			}
			reasons, eligible, err := env.due(ctx, name)
			if err != nil {
				return err
			}
			if len(accounts) == 0 {
				for acct := range reasons {
					accounts = append(accounts, acct)
				}
				slices.Sort(accounts)
			}
			for _, a := range accounts {
				if !eligible[a] {
					return fmt.Errorf("%s/%s: not an enabled partner account on the gateway", name, a)
				}
				if reasons[a] == "" {
					reasons[a] = "requested by EDT"
				}
			}
			w := cmd.OutOrStdout()
			if len(accounts) == 0 {
				fmt.Fprintln(w, "No partner key is due for a change.")
				return nil
			}
			if dryRun {
				for _, a := range accounts {
					fmt.Fprintf(w, "would start  %s/%s: %s\n", name, a, reasons[a])
				}
				return nil
			}
			_, err = env.engine.Start(ctx, name, accounts, reasons)
			return err
		},
	}
	cmd.Flags().StringVar(&gwName, "gateway", "", "gateway (default: the one with a desk_url)")
	cmd.Flags().StringSliceVar(&accounts, "account", nil, "partner account(s) to change (default: every account whose key is due)")
	cmd.Flags().StringSliceVar(&endpoints, "endpoint", nil, "outbound: change OUR key on these vendor-managed endpoint(s)")
	cmd.Flags().StringVar(&reason, "reason", "requested by EDT", "with --endpoint: why, for the vendor's ticket")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "only list what would start")
	return cmd
}

// due audits the gateway and returns, per enabled inventory partner, why its key is due ("" if
// not), and which accounts may have a campaign at all.
func (c *campaignEnv) due(ctx context.Context, name string) (map[string]string, map[string]bool, error) {
	scans := scanGateways(ctx, c.inv, c.store, []inventory.Gateway{c.gws[name]}, c.clock)
	if scans[0].Error != "" {
		return nil, nil, fmt.Errorf("gateway %s: %s", name, scans[0].Error)
	}
	eligible := map[string]bool{}
	for _, a := range scans[0].Accounts {
		eligible[a.Account] = a.InInventory && a.OnGateway && a.Enabled
	}
	codes := map[string][]string{}
	for _, f := range sftpgo.Evaluate(c.inv.Policy, c.clock.Now(), scans[0].Accounts) {
		if eligible[f.Account] && slices.Contains(dueCodes, f.Code) && !slices.Contains(codes[f.Account], string(f.Code)) {
			codes[f.Account] = append(codes[f.Account], string(f.Code))
		}
	}
	reasons := map[string]string{}
	for a, cs := range codes {
		reasons[a] = strings.Join(cs, ", ")
	}
	return reasons, eligible, nil
}

func newCampaignRunCmd(g *globalOpts) *cobra.Command {
	var every, limit time.Duration
	var untilDone, once bool
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Drive open key changes forward: read the log, the desk and the gateway, then act",
		Long: `run reconciles every open key change, every --every (real time), until stopped.
Only one keyrot may run campaigns at a time (a lease in keyrot's state database).
In a scaled world, keep --every short: at x1440 one real second is 24 sim minutes, and a
partner failing to log in is banned within seconds.`,
		Example: `  keyrot -i world/inventory.yaml campaign run --every 1s --until-done
  keyrot -i world/inventory.yaml campaign run --once`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			env, err := openCampaign(ctx, g, cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer env.Close()
			defer env.engine.Release(context.Background())
			deadline := time.Now().Add(limit)
			for {
				if err := env.engine.Lease(ctx, 3*every+10*time.Second); err != nil {
					return err
				}
				if err := env.engine.Reconcile(ctx); err != nil && ctx.Err() == nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "keyrot campaign:", err)
				}
				if once {
					return nil
				}
				if untilDone {
					active, err := env.engine.Rotations(ctx, false)
					if err != nil {
						return err
					}
					out, err := env.engine.OutRotations(ctx, false)
					if err != nil {
						return err
					}
					if len(active)+len(out) == 0 {
						fmt.Fprintln(cmd.OutOrStdout(), "no open key changes left")
						return nil
					}
				}
				if limit > 0 && time.Now().After(deadline) {
					return nil
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(every):
				}
			}
		},
	}
	cmd.Flags().DurationVar(&every, "every", 2*time.Second, "time between looks at the world (real time)")
	cmd.Flags().DurationVar(&limit, "for", 0, "stop after this long (real time; 0 = no limit)")
	cmd.Flags().BoolVar(&untilDone, "until-done", false, "exit once no key change is open")
	cmd.Flags().BoolVar(&once, "once", false, "reconcile once and exit (for cron)")
	return cmd
}

func newCampaignStatusCmd(g *globalOpts) *cobra.Command {
	var asJSON, all, history bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show every key change: state, ticket, what it waits for",
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := openCampaign(cmd.Context(), g, nil)
			if err != nil {
				return err
			}
			defer env.Close()
			rs, err := env.engine.Rotations(cmd.Context(), all || history)
			if err != nil {
				return err
			}
			outs, err := env.engine.OutRotations(cmd.Context(), all || history)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				if len(outs) == 0 {
					return enc.Encode(rs) // unchanged for inbound-only inventories
				}
				return enc.Encode(struct {
					Inbound  []campaign.Rotation    `json:"inbound"`
					Outbound []campaign.OutRotation `json:"outbound"`
				}{rs, outs})
			}
			if len(rs) > 0 || len(outs) == 0 {
				printCampaign(w, env.clock, rs, history)
			}
			if len(outs) > 0 {
				printOutbound(w, env.clock, outs, history, len(rs) == 0)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.Flags().BoolVar(&all, "all", false, "include finished and rolled-back key changes")
	cmd.Flags().BoolVar(&history, "history", false, "print each key change's history (implies --all)")
	return cmd
}

func printCampaign(w io.Writer, clock *simclock.Clock, rs []campaign.Rotation, history bool) {
	now := clock.Now()
	if clock.Simulated() {
		fmt.Fprintf(w, "sim time %s (x%.0f)\n", now.Format("2006-01-02 Mon 15:04"), clock.Scale)
	}
	if len(rs) == 0 {
		fmt.Fprintln(w, "No key changes. Start one with: keyrot campaign start")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ACCOUNT\tSTATE\tTICKET\tDAY\tWAITING ON\tNEW KEY\tOLD KEYS\tNOW")
	for _, r := range rs {
		st := string(r.State)
		if r.Stuck {
			st += " (STUCK)"
		}
		left := 0
		for _, k := range r.OldKeys {
			if k.Removed == nil {
				left++
			}
		}
		old := "-"
		if len(r.OldKeys) > 0 {
			old = fmt.Sprintf("%d/%d left", left, len(r.OldKeys))
		}
		note := r.Note
		if !r.State.Active() {
			note = r.Events[len(r.Events)-1].Msg
		}
		waiting := "-"
		if who, since := r.WaitingOn(); who != "" {
			waiting = fmt.Sprintf("%s %.1fd", who, now.Sub(since).Hours()/24)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%.1f\t%s\t%s\t%s\t%s\n", r.Account, st, r.TicketID, now.Sub(r.Started).Hours()/24,
			waiting, orNone(shortFP(r.NewFP)), old, note)
	}
	tw.Flush()
	if !history {
		return
	}
	for _, r := range rs {
		fmt.Fprintf(w, "\n%s  %s/%s  (%s, %s)\n", r.ID, r.Gateway, r.Account, r.Partner, r.Reason)
		for _, e := range r.Events {
			fmt.Fprintf(w, "  %s  %-18s %s\n", e.At.Format("2006-01-02 15:04"), e.State, e.Msg)
		}
	}
}

// printOutbound: changes of OUR key on vendors' servers.
func printOutbound(w io.Writer, clock *simclock.Clock, rs []campaign.OutRotation, history, header bool) {
	now := clock.Now()
	if header && clock.Simulated() {
		fmt.Fprintf(w, "sim time %s (x%.0f)\n", now.Format("2006-01-02 Mon 15:04"), clock.Scale)
	}
	fmt.Fprintln(w, "\nOUTBOUND (our key on vendors' servers)")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENDPOINT\tSTATE\tTICKET\tDAY\tWAITING ON\tNEW KEY\tOLD KEY\tNOW")
	for _, r := range rs {
		st := string(r.State)
		switch {
		case r.Halted != "":
			st += " (HALTED)"
		case r.Stuck:
			st += " (STUCK)"
		}
		old := "in use"
		switch {
		case !r.OldGoneAt.IsZero():
			old = "refused"
		case !r.CutoverAt.IsZero():
			old = "fallback"
		}
		note := r.Note
		if !r.State.Active() {
			note = r.Events[len(r.Events)-1].Msg
		}
		waiting := "-"
		if who, since := r.WaitingOn(); who != "" {
			waiting = fmt.Sprintf("%s %.1fd", who, now.Sub(since).Hours()/24)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%.1f\t%s\t%s\t%s\t%s\n", r.Endpoint, st, orNone(r.TicketID), now.Sub(r.Started).Hours()/24,
			waiting, orNone(shortFP(r.NewFP)), old, note)
	}
	tw.Flush()
	if !history {
		return
	}
	for _, r := range rs {
		fmt.Fprintf(w, "\n%s  vendor/%s  (%s, account %s, %s)\n", r.ID, r.Endpoint, orNone(r.Vendor), r.Account, orNone(r.Reason))
		for _, e := range r.Events {
			fmt.Fprintf(w, "  %s  %-18s %s\n", e.At.Format("2006-01-02 15:04"), e.State, e.Msg)
		}
	}
}

func newCampaignResumeCmd(g *globalOpts) *cobra.Command {
	var endpoint string
	cmd := &cobra.Command{
		Use:   "resume --endpoint NAME WHY...",
		Short: "Hand a halted outbound key change back to keyrot, once a person has dealt with the cause",
		Long: `An outbound key change halts when keyrot must not go on by itself: a login at the vendor was
inconclusive (our egress IP may be blocked), our transfers failed, or the vendor wants a key our
policy does not allow. Deal with that first (with the vendor, by phone if need be), then resume.`,
		Example: `  keyrot -i world/inventory.yaml campaign resume --endpoint corvid "Corvid unblocked 172.30.0.30 (call ref 4471)"`,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := openCampaign(cmd.Context(), g, nil)
			if err != nil {
				return err
			}
			defer env.Close()
			r, err := env.engine.ResumeOut(cmd.Context(), endpoint, strings.Join(args, " "))
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "resumed %s (%s)\n", r.ID, r.State)
			return nil
		},
	}
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "vendor-managed endpoint")
	_ = cmd.MarkFlagRequired("endpoint")
	return cmd
}

func newCampaignReplyCmd(g *globalOpts) *cobra.Command {
	var gwName, endpoint string
	cmd := &cobra.Command{
		Use:     "reply (ACCOUNT | --endpoint NAME) MESSAGE...",
		Short:   "Answer a partner's question on its key-change ticket (as a person at EDT)",
		Example: `  keyrot -i world/inventory.yaml campaign reply borealis "Confirmed by phone with your support desk (ref TKT-0001)."`,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := openCampaign(cmd.Context(), g, nil)
			if err != nil {
				return err
			}
			defer env.Close()
			if endpoint != "" {
				id, err := env.engine.ReplyOut(cmd.Context(), endpoint, strings.Join(args, " "))
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "answered on %s\n", id)
				return nil
			}
			if len(args) < 2 {
				return fmt.Errorf("usage: campaign reply ACCOUNT MESSAGE... (or --endpoint NAME MESSAGE...)")
			}
			name, err := env.gateway(gwName)
			if err != nil {
				return err
			}
			id, err := env.engine.Reply(cmd.Context(), name, args[0], strings.Join(args[1:], " "))
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "answered on %s\n", id)
			return nil
		},
	}
	cmd.Flags().StringVar(&gwName, "gateway", "", "gateway (default: the one with a desk_url)")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "answer a vendor instead (outbound key change on this endpoint)")
	return cmd
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
