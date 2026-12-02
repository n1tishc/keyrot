package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// exitViolations is the exit code when the audit finds error-severity violations (for CI gates).
const exitViolations = 2

type auditOutput struct {
	GeneratedAt time.Time          `json:"generated_at"`
	Policy      inventory.Policy   `json:"policy"`
	Endpoints   int                `json:"endpoints_scanned"`
	Keys        int                `json:"keys_observed"`
	Summary     map[audit.Code]int `json:"summary"`
	Findings    []audit.Finding    `json:"findings"`
}

func newAuditCmd(g *globalOpts) *cobra.Command {
	var host string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Scan endpoints and flag policy violations (exit 2 on violations)",
		Long: `audit scans every endpoint (or --host) live, records what it saw in the inventory DB and
checks it against the inventory policy:

  WEAK_ALGORITHM / WEAK_KEY_SIZE  key type not allowed, or RSA below min_rsa_bits
  KEY_TOO_OLD / ROTATION_DUE      age from the key's created= tag, else first time keyrot saw it
  UNKNOWN_KEY                     authorized on the server but not managed or approved in inventory
  DUPLICATE_KEY                   the same key authorized on more than one vendor
  INSECURE_PERMISSIONS            ~/.ssh or authorized_keys group/world-writable
  SCAN_FAILED                     endpoint unreachable, auth failure or host key mismatch

Exit codes: 0 = clean (warnings allowed), 1 = keyrot error, 2 = policy violations.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			endpoints, err := selectEndpoints(inv, host, host == "")
			if err != nil {
				return err
			}
			store, err := openStore(inv)
			if err != nil {
				return err
			}
			defer store.Close()

			ctx := cmd.Context()
			results := collect(ctx, g, inv, endpoints)
			if err := recordScans(ctx, store, results); err != nil {
				return err
			}
			obs, nkeys, err := observations(ctx, inv, store, results)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			findings := audit.Evaluate(inv.Policy, now, obs)

			out := auditOutput{GeneratedAt: now, Policy: inv.Policy, Endpoints: len(results), Keys: nkeys,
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
	cmd.Flags().StringVar(&host, "host", "", "audit a single endpoint (default: all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// observations turns scan results into policy-engine input, resolving each key's age and
// whether it is managed/approved.
func observations(ctx context.Context, inv *inventory.Inventory, store *inventory.Store, results []scanResult) ([]audit.EndpointObservation, int, error) {
	var out []audit.EndpointObservation
	nkeys := 0
	for _, r := range results {
		e, _ := inv.Endpoint(r.Endpoint)
		o := audit.EndpointObservation{Endpoint: r.Endpoint, Account: r.Account, ScanError: r.Error, ErrorKind: r.ErrorKind}
		if r.ServerCertNotAfter != nil {
			o.ServerCertNotAfter = *r.ServerCertNotAfter
		}
		approved := map[string]string{}
		for _, x := range e.ExtraAuthorizedKeys {
			approved[x.Fingerprint] = x.Owner
		}
		for _, m := range r.Modes {
			o.Modes = append(o.Modes, audit.PathMode{Path: m.Path, Mode: m.Mode})
		}
		for _, k := range r.Keys {
			ko := audit.KeyObservation{Line: k.Line, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits,
				Comment: k.Comment, Managed: k.InUse, ApprovedBy: approved[k.Fingerprint], ParseError: k.ParseError,
				Cert: k.Credential == "x509"}
			if k.ParseError == "" && k.NotAfter != nil {
				nkeys++
				ko.Cert, ko.NotAfter = true, *k.NotAfter
				ko.Created, ko.AgeSource = *k.NotBefore, audit.AgeFromCert
			} else if k.ParseError == "" {
				nkeys++
				if t, ok := sshx.CreatedFromComment(k.Comment); ok {
					ko.Created, ko.AgeSource = t, audit.AgeFromComment
				} else {
					first, err := store.FirstSeen(ctx, r.Endpoint, r.Account, k.Fingerprint)
					if err != nil {
						return nil, 0, err
					}
					ko.Created, ko.AgeSource = first, audit.AgeFromFirstSeen
				}
			}
			o.Keys = append(o.Keys, ko)
		}
		out = append(out, o)
	}
	return out, nkeys, nil
}

func printAudit(w io.Writer, out auditOutput) {
	fmt.Fprintf(w, "keyrot audit  %s  (%d endpoints, %d keys)\n", out.GeneratedAt.Format(time.RFC3339), out.Endpoints, out.Keys)
	fmt.Fprintf(w, "policy: types=%s  min_rsa_bits=%d  max_age=%dd  warn=%dd\n\n",
		strings.Join(out.Policy.AllowedKeyTypes, ","), out.Policy.MinRSABits, out.Policy.MaxKeyAgeDays, out.Policy.RotationDueWarningDays)

	if len(out.Findings) == 0 {
		fmt.Fprintln(w, "No findings. All keys comply with policy.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENDPOINT\tSEVERITY\tCODE\tFINGERPRINT\tDETAIL")
	for _, f := range out.Findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Endpoint, f.Severity, f.Code, shortFP(f.Fingerprint), f.Detail)
	}
	_ = tw.Flush()

	errs, warns := 0, 0
	for _, f := range out.Findings {
		if f.Severity == audit.SeverityError {
			errs++
		} else {
			warns++
		}
	}
	fmt.Fprintf(w, "\nSummary: %d violation(s), %d warning(s)\n", errs, warns)
	for _, c := range audit.AllCodes {
		if n := out.Summary[c]; n > 0 {
			fmt.Fprintf(w, "  %-22s %d\n", c, n)
		}
	}
}

// shortFP abbreviates "SHA256:abcdef..." for tables.
func shortFP(fp string) string {
	if len(fp) > 19 {
		return fp[:19] + "…"
	}
	return fp
}
