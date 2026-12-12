package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/awstransfer"
	"github.com/n1tishc/keyrot/internal/certrot"
	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/ssmkeys"
)

type rotateOpts struct {
	host        string
	all         bool
	account     string
	dryRun      bool
	force       bool
	concurrency int
	grace       time.Duration
	asJSON      bool
	failAt      string
}

func newRotateCmd(g *globalOpts) *cobra.Command {
	o := &rotateOpts{}
	cmd := &cobra.Command{
		Use:   "rotate (--host <endpoint> | --all)",
		Short: "Zero-downtime client key rotation: generate, stage, verify, cut over, revoke, verify",
		Long: `rotate replaces the client key for an endpoint without any window in which transfers fail:

  PREFLIGHT       control session with the current key; StrictModes permission check;
                  baseline transfer; authorized_keys snapshot
  GENERATE        new ed25519 key
  STAGE           backup, then append new public key (old + new both valid: the overlap period)
  VERIFY_NEW      SFTP upload/download/SHA-256 round trip with the NEW key
  CUTOVER         atomically repoint <endpoint>.current to the new key
  REVOKE          remove the old public key (after --grace)
  VERIFY_REVOKED  old key must be REJECTED, new key must still transfer

Any failure after PREFLIGHT rolls back: authorized_keys restored from the snapshot, client
pointer restored, new key discarded, old key re-verified. Every step goes to the JSONL audit log.

With --all, endpoints rotate in parallel (--concurrency) and independently: one vendor failing
never blocks or rolls back another. Endpoints outside their rotation_window are skipped unless
--force. Exit code is 1 if any endpoint failed.`,
		Example: `  keyrot rotate --host vendor-a --dry-run
  keyrot rotate --host vendor-a --account svc_edt
  keyrot rotate --all --concurrency 2`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (o.host == "") == !o.all {
				return fmt.Errorf("specify exactly one of --host or --all")
			}
			switch rotate.Step(o.failAt) {
			case "", rotate.StepStage, rotate.StepVerifyNew, rotate.StepCutover, rotate.StepRevoke, rotate.StepVerifyRevoked:
			default:
				return fmt.Errorf("--drill-fail-at: unknown step %q", o.failAt)
			}
			if o.concurrency < 1 {
				o.concurrency = 1
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			endpoints, err := selectEndpoints(inv, o.host, o.all)
			if err != nil {
				return err
			}
			// A vendor-managed key store is the vendor's to change: rotate would have to edit it.
			var own []inventory.Endpoint
			for _, e := range endpoints {
				if !e.IsVendorManaged() {
					own = append(own, e)
					continue
				}
				if !o.all {
					return fmt.Errorf("endpoint %s is vendor-managed: only %s's admins can change the keys on it; "+
						"use: keyrot campaign start --endpoint %s", e.Name, orNone(e.Vendor), e.Name)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "skipping %s: vendor-managed (keyrot campaign start --endpoint %s)\n", e.Name, e.Name)
			}
			if len(own) == 0 {
				return fmt.Errorf("no endpoint keyrot can rotate itself: every selected endpoint is vendor-managed (keyrot campaign)")
			}
			endpoints = own
			if o.account != "" {
				for _, e := range endpoints {
					if e.Account != o.account {
						return fmt.Errorf("endpoint %s is configured for account %q, not %q", e.Name, e.Account, o.account)
					}
				}
			}
			lg, err := openEventLog(inv)
			if err != nil {
				return err
			}
			defer lg.Close()

			var progress io.Writer = cmd.OutOrStdout()
			if o.asJSON {
				progress = cmd.ErrOrStderr()
			}
			results := rotateMany(cmd.Context(), g, inv, endpoints, lg, o, progress)

			w := cmd.OutOrStdout()
			if o.asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				var v any = results
				if !o.all {
					v = results[0]
				}
				_ = enc.Encode(v)
			} else {
				for _, r := range results {
					printRotationResult(w, r)
				}
				if o.all {
					printRotationSummary(w, results)
				}
			}
			failed := 0
			for _, r := range results {
				switch r.Status {
				case rotate.StatusFailed:
					failed++
				case rotate.StatusSuccess:
					e, _ := inv.Endpoint(r.Endpoint)
					refreshInventory(cmd.Context(), g, inv, e)
				}
			}
			if failed > 0 {
				return &exitError{code: 1, err: fmt.Errorf("")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&o.host, "host", "", "endpoint name from the inventory")
	cmd.Flags().BoolVar(&o.all, "all", false, "rotate every endpoint in the inventory")
	cmd.Flags().IntVar(&o.concurrency, "concurrency", 2, "with --all: endpoints rotated in parallel")
	cmd.Flags().BoolVar(&o.force, "force", false, "rotate even outside the endpoint's rotation_window")
	cmd.Flags().StringVar(&o.account, "account", "", "assert the remote account (must match inventory)")
	cmd.Flags().BoolVar(&o.dryRun, "dry-run", false, "run read-only preflight and print the plan; change nothing")
	cmd.Flags().DurationVar(&o.grace, "grace", 2*time.Second, "pause between cutover and revoke for in-flight jobs")
	cmd.Flags().BoolVar(&o.asJSON, "json", false, "print the result as JSON (progress goes to stderr)")
	cmd.Flags().StringVar(&o.failAt, "drill-fail-at", "",
		"rollback drill: inject a failure right after STEP really executes (STAGE|VERIFY_NEW|CUTOVER|REVOKE|VERIFY_REVOKED)")
	return cmd
}

// rotateMany rotates endpoints with bounded concurrency. Each endpoint is fully independent:
// its own control session, snapshot, rollback and audit events.
func rotateMany(ctx context.Context, g *globalOpts, inv *inventory.Inventory, endpoints []inventory.Endpoint,
	lg *eventlog.Logger, o *rotateOpts, progress io.Writer) []rotate.Result {
	results := make([]rotate.Result, len(endpoints))
	sem := make(chan struct{}, o.concurrency)
	var mu sync.Mutex // serialises progress lines from concurrent rotations
	var wg sync.WaitGroup
	batch := len(endpoints) > 1
	for i, e := range endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runID := newRunID()
			if ok, reason := e.RotationWindow.Allows(time.Now()); !ok && !o.force && !o.dryRun {
				results[i] = rotate.Result{Endpoint: e.Name, Account: e.Account, RunID: runID,
					Status: rotate.StatusSkipped, SkipReason: reason, Started: time.Now().UTC(), Steps: []rotate.StepRecord{}}
				_ = lg.Log(eventlog.Event{RunID: runID, Host: e.Name, Account: e.Account, Action: "ROTATE_SKIPPED",
					Result: eventlog.ResultSkipped, Details: map[string]string{"reason": reason}})
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			var out io.Writer = progress
			if batch {
				out = &linePrefixer{w: progress, mu: &mu, prefix: fmt.Sprintf("[%s] ", e.Name)}
			}
			fmt.Fprintf(out, "rotate %s (%s@%s)%s\n", e.Name, e.Account, e.Addr(), map[bool]string{true: "  [dry run]"}[o.dryRun])
			results[i] = runRotation(ctx, g, inv, e, lg, o, runID, out)
		}()
	}
	wg.Wait()
	return results
}

func runRotation(ctx context.Context, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint,
	lg *eventlog.Logger, o *rotateOpts, runID string, progress io.Writer) rotate.Result {
	if e.IsCert() {
		return runCertRotation(ctx, inv, e, lg, o, runID, progress)
	}
	dial := func(ctx context.Context, s ssh.Signer) (*sshx.Client, error) { return g.dialWith(ctx, inv, e, s) }
	backups := filepath.Join(inv.StateDir(), "backups")
	r := &rotate.Rotator{
		Cfg: rotate.Config{Endpoint: e.Name, Account: e.Account, RunID: runID, DryRun: o.dryRun, Grace: o.grace,
			FailAt: rotate.Step(o.failAt)},
		OpenServer: rotate.OpenAuthorizedKeysServer(dial, e.Name, runID, backups),
		Prober:     rotate.SSHProber{Dial: dial},
		Keys:       rotate.FileKeys{KeysDir: inv.KeysDir(), Endpoint: e.Name},
		Log:        lg,
		Progress:   progress,
	}
	if e.IsAWSTransfer() {
		// Same state machine; keys are staged/revoked through the Transfer Family API, and the
		// SFTP verification still goes through the server endpoint with strict host key checks.
		api, err := awstransfer.NewAPI(ctx, e.AWSTransfer.Region)
		if err != nil {
			return rotate.Result{Endpoint: e.Name, Account: e.Account, RunID: runID, Status: rotate.StatusFailed,
				FailedStep: rotate.StepPreflight, Error: err.Error(), Steps: []rotate.StepRecord{}}
		}
		r.OpenServer = awstransfer.Open(api, e.AWSTransfer.ServerID, e.Account, e.Name, runID, backups)
		r.Prober = rotate.SSHProber{Dial: dial, RejectWithin: 30 * time.Second}
	}
	if e.IsSSM() {
		// Same state machine; authorized_keys is edited through SSM Run Command (IAM control
		// channel), verification is still a real SFTP round trip with strict host key checking.
		api, err := ssmkeys.NewAPI(ctx, e.SSM.Region)
		if err != nil {
			return rotate.Result{Endpoint: e.Name, Account: e.Account, RunID: runID, Status: rotate.StatusFailed,
				FailedStep: rotate.StepPreflight, Error: err.Error(), Steps: []rotate.StepRecord{}}
		}
		r.OpenServer = ssmkeys.Open(api, e.SSM.InstanceID, e.Account, e.Name, runID, backups)
	}
	return r.Run(ctx)
}

// runCertRotation rotates an FTPS/AS2 client certificate with the same state machine.
func runCertRotation(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint,
	lg *eventlog.Logger, o *rotateOpts, runID string, progress io.Writer) rotate.Result {
	prober, err := certProber(inv, e)
	if err != nil {
		return rotate.Result{Endpoint: e.Name, Account: e.Account, RunID: runID, Status: rotate.StatusFailed,
			FailedStep: rotate.StepPreflight, Error: err.Error(), Started: time.Now().UTC(), Steps: []rotate.StepRecord{}}
	}
	r := &certrot.Rotator{
		Cfg: certrot.Config{Endpoint: e.Name, Account: e.Account, Credential: e.Protocol + "-client-cert", RunID: runID,
			DryRun: o.dryRun, Grace: o.grace, FailAt: rotate.Step(o.failAt), BackupDir: filepath.Join(inv.StateDir(), "backups")},
		Partner:  partnerFor(inv, e),
		Prober:   prober,
		Store:    certStore(inv, e),
		Log:      lg,
		Progress: progress,
	}
	if e.Protocol == inventory.ProtocolAS2 {
		r.Cfg.Credential = "as2-signing-cert"
	}
	return r.Run(ctx)
}

func printRotationResult(w io.Writer, r rotate.Result) {
	fmt.Fprintln(w)
	switch r.Status {
	case rotate.StatusSuccess:
		fmt.Fprintf(w, "SUCCESS  %s rotated in %s\n", r.Endpoint, r.Duration.Round(time.Millisecond))
		fmt.Fprintf(w, "  old key  %s  (revoked, verified rejected)\n", r.OldFingerprint)
		fmt.Fprintf(w, "  new key  %s  %s\n", r.NewFingerprint, sshx.DisplayPath(r.NewKeyPath))
	case rotate.StatusPlanned:
		fmt.Fprintf(w, "PLAN for %s (nothing changed):\n", r.Endpoint)
		for i, p := range r.Plan {
			fmt.Fprintf(w, "  %d. %s\n", i+1, p)
		}
	case rotate.StatusFailed:
		fmt.Fprintf(w, "FAILED   %s at %s", r.Endpoint, r.FailedStep)
		if r.ErrorKind != "" && r.ErrorKind != sshx.KindError {
			fmt.Fprintf(w, " [%s]", r.ErrorKind)
		}
		fmt.Fprintf(w, "\n  error: %s\n", r.Error)
		switch {
		case r.RolledBack:
			fmt.Fprintln(w, "  rollback: OK - server-side trust (authorized_keys / partner trust list) and client credential restored and verified")
		case r.RollbackError != "":
			fmt.Fprintf(w, "  rollback: FAILED - %s\n  MANUAL ACTION REQUIRED (backup: %s)\n", r.RollbackError, r.BackupRef)
		default:
			fmt.Fprintln(w, "  no changes were made (failed before anything was modified)")
		}
		if hint := failureHint(r.ErrorKind); hint != "" {
			fmt.Fprintf(w, "  hint: %s\n", hint)
		}
	case rotate.StatusSkipped:
		fmt.Fprintf(w, "SKIPPED  %s: %s\n", r.Endpoint, r.SkipReason)
	}
}

func printRotationSummary(w io.Writer, results []rotate.Result) {
	counts := map[rotate.Status]int{}
	fmt.Fprintln(w, "\nSUMMARY")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENDPOINT\tSTATUS\tDURATION\tDETAIL")
	for _, r := range results {
		counts[r.Status]++
		detail := ""
		switch r.Status {
		case rotate.StatusSuccess:
			detail = fmt.Sprintf("%s → %s", shortFP(r.OldFingerprint), shortFP(r.NewFingerprint))
		case rotate.StatusFailed:
			detail = fmt.Sprintf("at %s", r.FailedStep)
			if r.ErrorKind != "" && r.ErrorKind != sshx.KindError {
				detail += " [" + r.ErrorKind + "]"
			}
			switch {
			case r.RolledBack:
				detail += ", rolled back"
			case r.RollbackError != "":
				detail += ", ROLLBACK FAILED"
			default:
				detail += ", no changes made"
			}
		case rotate.StatusSkipped:
			detail = r.SkipReason
		case rotate.StatusPlanned:
			detail = "dry run"
		}
		dur := "-"
		if r.Duration > 0 {
			dur = r.Duration.Round(10 * time.Millisecond).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Endpoint, strings.ToUpper(string(r.Status)), dur, detail)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\n%d succeeded, %d failed, %d skipped", counts[rotate.StatusSuccess], counts[rotate.StatusFailed], counts[rotate.StatusSkipped])
	if counts[rotate.StatusPlanned] > 0 {
		fmt.Fprintf(w, ", %d planned", counts[rotate.StatusPlanned])
	}
	fmt.Fprintln(w)
}

// linePrefixer prefixes each complete line with the endpoint name and writes it atomically,
// so concurrent rotations produce readable interleaved output.
type linePrefixer struct {
	w      io.Writer
	mu     *sync.Mutex
	prefix string
	buf    []byte
}

func (p *linePrefixer) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			return len(b), nil
		}
		p.mu.Lock()
		_, err := fmt.Fprintf(p.w, "%s%s\n", p.prefix, p.buf[:i])
		p.mu.Unlock()
		p.buf = p.buf[i+1:]
		if err != nil {
			return len(b), err
		}
	}
}

func failureHint(kind string) string {
	switch kind {
	case sshx.KindAuthFailed:
		return "the server rejected our current key. Check the vendor's sshd log; a common cause is StrictModes " +
			"refusing a group/world-writable ~/.ssh (docs/RUNBOOK.md#rca-vendor-c-auth-failure)"
	case sshx.KindInsecurePermissions:
		return "fix permissions on the vendor side (chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys), then retry"
	case string(sshx.HostKeyMismatch):
		return "the vendor's host key changed. Confirm out of band, then: keyrot hostkey accept --host <name> --fingerprint <SHA256:...>"
	case sshx.KindUnreachable, sshx.KindTimeout:
		return "check network path / firewall allow-list / vendor SFTP service status"
	}
	return ""
}

// refreshInventory re-scans an endpoint after a successful rotation so the DB reflects it.
func refreshInventory(ctx context.Context, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint) {
	store, err := openStore(inv)
	if err != nil {
		return
	}
	defer store.Close()
	_ = recordScans(ctx, store, []scanResult{scanEndpoint(ctx, g, inv, e)})
}

func openEventLog(inv *inventory.Inventory) (*eventlog.Logger, error) {
	return eventlog.Open(filepath.Join(inv.StateDir(), "audit.log.jsonl"))
}

func newRunID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%x", time.Now().UTC().Format("20060102T150405Z"), b)
}
