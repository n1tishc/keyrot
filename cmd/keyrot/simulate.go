package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/program"
)

// labSecondsPerRotation is the measured wall time of one full rotation in the lab (rotate output,
// about 2.2-2.6 s including the 2 s grace period). It only feeds the engine-time estimate.
const labSecondsPerRotation = 2.3

type simulateOutput struct {
	Assumptions    []string            `json:"assumptions"`
	PlanMillis     int64               `json:"plan_ms"`
	Summary        program.LoadSummary `json:"summary"`
	NeedsPerson    int                 `json:"needs_person"`
	Concurrency    int                 `json:"concurrency"`
	PeakEngineMins float64             `json:"peak_week_engine_minutes"`
}

func newSimulateCmd(g *globalOpts) *cobra.Command {
	var n, weeks, horizonDays, concurrency int
	var seed int64
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "simulate",
		Short: "Plan a synthetic estate (e.g. 17,000 key exchanges) to size the rotation programme",
		Long: `simulate generates a synthetic key estate in memory and runs it through the same planner as
'keyrot program', using the policy from the inventory. Nothing is contacted and nothing is written.

It answers the programme questions before any vendor is touched: how many exchanges are overdue or
at risk, how many vendor notices go out each week, which week carries the most rotations, and how
long the rotation engine would run for that week. The estate's mix is printed with the result.`,
		Example: `  keyrot simulate --endpoints 17000
  keyrot simulate --endpoints 17000 --seed 7 --weeks 12 --json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if n < 1 {
				return fmt.Errorf("--endpoints must be at least 1")
			}
			if weeks < 1 || concurrency < 1 {
				return fmt.Errorf("--weeks and --concurrency must be at least 1")
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			opts := program.DefaultSimOptions(n)
			opts.Seed = seed
			now := time.Now().UTC()
			simInv, obs := program.Synthesize(inv.Policy, opts, now)

			start := time.Now()
			items := program.Plan(inv.Policy, simInv, obs, now, time.Duration(horizonDays)*24*time.Hour)
			elapsed := time.Since(start)
			sum := program.Summarize(items, now, weeks)

			out := simulateOutput{
				Assumptions:    program.SimAssumptions(opts),
				PlanMillis:     elapsed.Milliseconds(),
				Summary:        sum,
				NeedsPerson:    sum.ByStatus[program.Overdue] + sum.ByStatus[program.AtRisk],
				Concurrency:    concurrency,
				PeakEngineMins: float64(sum.Peak.Rotations) * labSecondsPerRotation / float64(concurrency) / 60,
			}
			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			}
			printSimulation(w, out, inv.Policy.MaxKeyAgeDays, inv.Policy.VendorNoticeDays, elapsed)
			return nil
		},
	}
	cmd.Flags().IntVar(&n, "endpoints", 17000, "number of key exchanges to generate")
	cmd.Flags().Int64Var(&seed, "seed", 42, "random seed (same seed, same estate)")
	cmd.Flags().IntVar(&weeks, "weeks", 8, "weeks of workload to show")
	cmd.Flags().IntVar(&horizonDays, "horizon", 30, "days ahead that count as scheduled (as in 'keyrot program')")
	cmd.Flags().IntVar(&concurrency, "concurrency", 20, "parallel rotations assumed for the engine-time estimate")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func printSimulation(w io.Writer, o simulateOutput, maxAge, notice int, elapsed time.Duration) {
	s := o.Summary
	fmt.Fprintf(w, "keyrot simulate  %s synthetic key exchanges (in memory; nothing is contacted)\n", commas(s.Items))
	fmt.Fprintf(w, "policy from inventory: max key age %dd, vendor notice %dd\n", maxAge, notice)
	fmt.Fprintln(w, "assumed estate:")
	for _, a := range o.Assumptions {
		fmt.Fprintf(w, "  %s\n", a)
	}
	fmt.Fprintf(w, "\nplanned %s exchanges in %s\n\n", commas(s.Items), roundDuration(elapsed))

	fmt.Fprintf(w, "%-12s %9s %6s\n", "STATUS", "ENDPOINTS", "SHARE")
	for _, st := range []program.Status{program.Overdue, program.AtRisk, program.Unreachable, program.NotifyNow, program.Scheduled, program.NotDue} {
		c := s.ByStatus[st]
		if c == 0 && st == program.Unreachable {
			continue
		}
		fmt.Fprintf(w, "%-12s %9s %5d%%\n", st, commas(c), pct(c, s.Items))
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%-20s %9s %15s\n", "WEEK OF (MON, UTC)", "ROTATIONS", "VENDOR NOTICES")
	for _, wk := range s.Weeks {
		fmt.Fprintf(w, "%-20s %9s %15s\n", wk.Start.Format("2006-01-02"), commas(wk.Rotations), commas(wk.Notices))
	}
	fmt.Fprintf(w, "%-20s %9s %15s\n", "later", commas(s.RotationsLater), commas(s.NoticesLater))

	fmt.Fprintln(w)
	fmt.Fprintf(w, "needs a person: %s (OVERDUE: agree an emergency change; AT_RISK: ask for an earlier window or shorter notice)\n",
		commas(o.NeedsPerson))
	if s.Peak.Rotations > 0 {
		fmt.Fprintf(w, "peak week: %s, %s rotations (~%s a day)\n",
			s.Peak.Start.Format("2006-01-02"), commas(s.Peak.Rotations), commas((s.Peak.Rotations+6)/7))
		fmt.Fprintf(w, "engine time for the peak week at --concurrency %d: ~%.0f min (%.1f s per rotation, measured in the lab)\n",
			o.Concurrency, o.PeakEngineMins, labSecondsPerRotation)
	}
}

func pct(part, total int) int {
	if total == 0 {
		return 0
	}
	return (part*100 + total/2) / total
}

// commas formats 17000 as 17,000.
func commas(n int) string {
	s := strconv.Itoa(n)
	neg := n < 0
	if neg {
		s = s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// roundDuration keeps sub-millisecond timings readable (small estates plan in microseconds).
func roundDuration(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d.Round(time.Microsecond)
	}
	return d.Round(time.Millisecond)
}
