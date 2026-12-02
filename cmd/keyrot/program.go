package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/program"
	"github.com/n1tishc/keyrot/internal/sshx"
)

func newProgramCmd(g *globalOpts) *cobra.Command {
	var horizonDays int
	var icsPath, noticesDir, from string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "program",
		Short: "Plan the vendor rotation programme: due dates, windows, notice deadlines, vendor notices",
		Long: `program turns the inventory into a rotation schedule a team can run with vendors:

  for every managed SSH key / client certificate
    due        max_key_age_days after creation (keys) or NotAfter (certificates)
    planned    first agreed rotation_window inside the warning horizon before the due date that
               still gives the vendor vendor_notice_days (or the endpoint's notice_days) of notice
    notify by  planned - notice
    action     what the vendor has to do (nothing for self-service authorized_keys; trust the new
               certificate for FTPS/AS2)

Statuses: OVERDUE, AT_RISK (no window with full notice before the due date), UNREACHABLE,
NOTIFY_NOW, SCHEDULED, OK. Exit code 2 if anything is OVERDUE, AT_RISK or UNREACHABLE.

--notices writes one ready-to-send email per endpoint that needs a notice; --ics writes the plan
as a calendar (with a reminder at the notify-by time) for the team calendar.`,
		Example: `  keyrot program
  keyrot program --notices notices/ --ics rotations.ics --from "EDT platform team <edt@example.com>"`,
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
			items := program.Plan(inv.Policy, inv, obs, now, time.Duration(horizonDays)*24*time.Hour)
			w := cmd.OutOrStdout()

			if noticesDir != "" {
				if err := os.MkdirAll(noticesDir, 0o755); err != nil {
					return err
				}
				lg, err := openEventLog(inv)
				if err != nil {
					return err
				}
				defer lg.Close()
				n := 0
				for _, it := range items {
					if it.Status != program.NotifyNow && it.Status != program.AtRisk && it.Status != program.Overdue {
						continue
					}
					path := filepath.Join(noticesDir, it.Endpoint+".txt")
					if err := os.WriteFile(path, []byte(program.Notice(it, from)), 0o644); err != nil {
						return err
					}
					_ = lg.Log(eventlog.Event{Host: it.Endpoint, Action: "PROGRAM_NOTICE_DRAFTED", Result: eventlog.ResultOK,
						OldFingerprint: it.Fingerprint, Details: map[string]string{"planned": it.Planned.Format(time.RFC3339),
							"notify_by": it.NotifyBy.Format(time.RFC3339), "status": string(it.Status), "file": sshx.DisplayPath(path)}})
					n++
				}
				if !asJSON {
					fmt.Fprintf(w, "wrote %d notice(s) to %s\n", n, sshx.DisplayPath(noticesDir))
				}
			}
			if icsPath != "" {
				if err := os.WriteFile(icsPath, program.ICS(items, now), 0o644); err != nil {
					return err
				}
				if !asJSON {
					fmt.Fprintf(w, "wrote calendar %s\n", sshx.DisplayPath(icsPath))
				}
			}

			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				if err := enc.Encode(items); err != nil {
					return err
				}
			} else {
				printProgram(w, items, now, horizonDays)
			}
			if program.NeedsAttention(items) {
				return &exitError{code: 2, err: fmt.Errorf("rotation programme needs attention")}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&horizonDays, "horizon", 30, "days ahead that count as scheduled (later = OK)")
	cmd.Flags().StringVar(&icsPath, "ics", "", "write the plan as an iCalendar file")
	cmd.Flags().StringVar(&noticesDir, "notices", "", "write vendor notice emails (one .txt per endpoint) into this directory")
	cmd.Flags().StringVar(&from, "from", "EDT platform team", "sender shown in vendor notices")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func printProgram(w interface{ Write([]byte) (int, error) }, items []program.Item, now time.Time, horizon int) {
	fmt.Fprintf(w, "keyrot rotation programme  %s  (horizon %d days)\n\n", now.Format(time.RFC3339), horizon)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tENDPOINT\tVENDOR\tCREDENTIAL\tDUE\tPLANNED (UTC)\tNOTIFY BY\tNOTICE")
	day := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("Mon 01-02")
	}
	for _, it := range items {
		planned := "-"
		if !it.Planned.IsZero() {
			planned = it.Planned.UTC().Format("Mon 01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%dd\n", it.Status, it.Endpoint, it.Vendor, it.Credential,
			day(it.Due), planned, day(it.NotifyBy), it.NoticeDays)
	}
	_ = tw.Flush()
	for _, it := range items {
		if it.Note != "" {
			fmt.Fprintf(w, "\n%s %s: %s", it.Status, it.Endpoint, it.Note)
		}
	}
	fmt.Fprintln(w)
}
