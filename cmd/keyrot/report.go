package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/report"
)

func newReportCmd(g *globalOpts) *cobra.Command {
	var out, note string
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Generate a static HTML KPI report (live scan + audit log)",
		Long: `report scans every endpoint (like audit), reads the JSONL audit log and writes a single static
HTML page with: keys under management, keys by age bucket, keys due in the next N days, policy
violations by type, rotation success rate and mean duration, last rotation per vendor and host key
incidents.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			store, err := openStore(inv)
			if err != nil {
				return err
			}
			defer store.Close()
			ctx := cmd.Context()

			results := collect(ctx, g, inv, inv.Endpoints)
			if err := recordScans(ctx, store, results); err != nil {
				return err
			}
			obs, _, err := observations(ctx, inv, store, results)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			findings := audit.Evaluate(inv.Policy, now, obs)
			events, bad, err := eventlog.ReadAll(filepath.Join(inv.StateDir(), "audit.log.jsonl"))
			if err != nil {
				return err
			}
			if bad > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: skipped %d malformed audit log line(s)\n", bad)
			}
			d := report.Build(inv.Policy, inv, obs, findings, events, now)
			d.Note = note

			tmp := out + ".tmp"
			f, err := os.Create(tmp)
			if err != nil {
				return err
			}
			if err := report.Render(f, d); err != nil {
				f.Close()
				os.Remove(tmp)
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			if err := os.Rename(tmp, out); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s: %d managed keys, %d violations, %d due soon, %d overdue, rotation success %s over %d run(s)\n",
				out, d.ManagedKeys, d.ViolationsTotal, d.DueSoon, d.Overdue, pctString(d.RotationSuccess), d.RotationsAttempts)
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "out", "o", "report.html", "output file")
	cmd.Flags().StringVar(&note, "note", "", "banner text shown under the title (e.g. provenance of an example report)")
	return cmd
}

func pctString(f float64) string {
	if f < 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.0f%%", f*100)
}
