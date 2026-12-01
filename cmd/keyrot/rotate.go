package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/rotate"
	"github.com/n1tishc/keyrot/internal/sshx"
)

type rotateOpts struct {
	host    string
	account string
	dryRun  bool
	grace   time.Duration
	asJSON  bool
	failAt  string
}

func newRotateCmd(g *globalOpts) *cobra.Command {
	o := &rotateOpts{}
	cmd := &cobra.Command{
		Use:   "rotate --host <endpoint>",
		Short: "Zero-downtime client key rotation: generate, stage, verify, cut over, revoke, verify",
		Long: `rotate replaces the client key for an endpoint without any window in which transfers fail:

  PREFLIGHT       control session with the current key; StrictModes permission check; backup
  GENERATE        new ed25519 key
  STAGE           append new public key (old + new both valid: the overlap period)
  VERIFY_NEW      SFTP upload/download/SHA-256 round trip with the NEW key
  CUTOVER         atomically repoint <endpoint>.current to the new key
  REVOKE          remove the old public key (after --grace)
  VERIFY_REVOKED  old key must be REJECTED, new key must still transfer

Any failure after PREFLIGHT rolls back: authorized_keys restored from the snapshot, client
pointer restored, new key discarded, old key re-verified. Every step goes to the JSONL audit log.`,
		Example: `  keyrot rotate --host vendor-a --dry-run
  keyrot rotate --host vendor-a --account svc_edt`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.host == "" {
				return fmt.Errorf("--host is required")
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			e, err := inv.Endpoint(o.host)
			if err != nil {
				return err
			}
			switch rotate.Step(o.failAt) {
			case "", rotate.StepStage, rotate.StepVerifyNew, rotate.StepCutover, rotate.StepRevoke, rotate.StepVerifyRevoked:
			default:
				return fmt.Errorf("--drill-fail-at: unknown step %q", o.failAt)
			}
			if o.account != "" && o.account != e.Account {
				return fmt.Errorf("endpoint %s is configured for account %q, not %q", e.Name, e.Account, o.account)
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
			fmt.Fprintf(progress, "rotate %s (%s@%s)%s\n", e.Name, e.Account, e.Addr(), map[bool]string{true: "  [dry run]"}[o.dryRun])
			res := runRotation(cmd.Context(), g, inv, e, lg, o, newRunID(), progress)

			if o.asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				_ = enc.Encode(res)
			} else {
				printRotationResult(cmd.OutOrStdout(), res)
			}
			if res.Status == rotate.StatusFailed {
				return &exitError{code: 1, err: fmt.Errorf("")}
			}
			if res.Status == rotate.StatusSuccess {
				refreshInventory(cmd.Context(), g, inv, e)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&o.host, "host", "", "endpoint name from the inventory")
	cmd.Flags().StringVar(&o.account, "account", "", "assert the remote account (must match inventory)")
	cmd.Flags().BoolVar(&o.dryRun, "dry-run", false, "run read-only preflight and print the plan; change nothing")
	cmd.Flags().DurationVar(&o.grace, "grace", 2*time.Second, "pause between cutover and revoke for in-flight jobs")
	cmd.Flags().BoolVar(&o.asJSON, "json", false, "print the result as JSON (progress goes to stderr)")
	cmd.Flags().StringVar(&o.failAt, "drill-fail-at", "",
		"rollback drill: inject a failure right after STEP really executes (STAGE|VERIFY_NEW|CUTOVER|REVOKE|VERIFY_REVOKED)")
	return cmd
}

func runRotation(ctx context.Context, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint,
	lg *eventlog.Logger, o *rotateOpts, runID string, progress io.Writer) rotate.Result {
	dial := func(ctx context.Context, s ssh.Signer) (*sshx.Client, error) { return g.dialWith(ctx, inv, e, s) }
	r := &rotate.Rotator{
		Cfg: rotate.Config{Endpoint: e.Name, Account: e.Account, RunID: runID, DryRun: o.dryRun, Grace: o.grace,
			FailAt: rotate.Step(o.failAt)},
		OpenServer: rotate.OpenAuthorizedKeysServer(dial, e.Name, runID,
			filepath.Join(inv.StateDir(), "backups")),
		Prober:   rotate.SSHProber{Dial: dial},
		Keys:     rotate.FileKeys{KeysDir: inv.KeysDir(), Endpoint: e.Name},
		Log:      lg,
		Progress: progress,
	}
	return r.Run(ctx)
}

func printRotationResult(w io.Writer, r rotate.Result) {
	fmt.Fprintln(w)
	switch r.Status {
	case rotate.StatusSuccess:
		fmt.Fprintf(w, "SUCCESS  %s rotated in %s\n", r.Endpoint, r.Duration.Round(time.Millisecond))
		fmt.Fprintf(w, "  old key  %s  (revoked, verified rejected)\n", r.OldFingerprint)
		fmt.Fprintf(w, "  new key  %s  %s\n", r.NewFingerprint, r.NewKeyPath)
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
			fmt.Fprintln(w, "  rollback: OK - original authorized_keys and client key restored and verified")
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
