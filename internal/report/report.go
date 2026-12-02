// Package report computes key-management KPIs and renders them as a single static HTML page.
//
// Build is pure (observations + findings + audit log events + clock -> KPIs) so the numbers are
// unit tested; Render only formats them.
package report

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
)

//go:embed report.html.tmpl
var tmplFS embed.FS

// AgeBuckets used in the report.
var AgeBuckets = []string{"0–30 days", "31–90 days", "90+ days"}

// Data is everything the report shows.
type Data struct {
	GeneratedAt time.Time
	Policy      inventory.Policy
	Note        string // optional banner text (e.g. "example report generated in CI")

	// Headline KPIs
	ManagedKeys       int // keys keyrot authenticates with (one per reachable endpoint)
	AuthorizedKeys    int // every key authorized on any endpoint (incl. unknown)
	EndpointsTotal    int
	EndpointsHealthy  int // reachable and no error-severity findings
	DueSoon           int // managed keys reaching max age within the warning horizon
	Overdue           int // managed keys past max age
	ViolationsTotal   int
	RotationSuccess   float64 // 0..1, excludes drills; -1 if no rotations yet
	RotationsAttempts int
	MeanRotation      time.Duration
	MeanRotationText  string
	Rollbacks         int
	Drills            int
	HostKeyIncidents  int

	AgeBucketCounts  []int           // aligned with AgeBuckets (all authorized keys)
	ViolationsByCode []CodeCount     // error-severity only, sorted
	Endpoints        []EndpointRow   // one per inventory endpoint
	Findings         []audit.Finding // all findings
	RecentRotations  []RotationRow   // newest first
	ChartJSON        template.JS     // chart datasets
	chart            map[string]any  // (for tests)
	lastRotation     map[string]time.Time
}

// CodeCount is a violation tally.
type CodeCount struct {
	Code  audit.Code
	Count int
}

// EndpointRow summarises one endpoint.
type EndpointRow struct {
	Name, Vendor, Contact string
	Window                string
	Status                string // OK, DUE, OVERDUE, VIOLATIONS, UNREACHABLE
	StatusClass           string
	KeyType               string
	KeyBits               int
	KeyFingerprint        string
	KeyAgeDays            int
	AgeSource             string
	DaysUntilDue          int
	AuthorizedKeys        int
	Errors, Warnings      int
	LastRotation          string
	ScanError             string
	dueHorizon            int
}

// RotationRow is one finished rotation run.
type RotationRow struct {
	When       time.Time
	Endpoint   string
	Result     string // success, failed, drill
	Tool       string
	Duration   string
	OldFP      string
	NewFP      string
	FailedStep string
	RolledBack bool
	Error      string
}

// Build computes the report.
func Build(p inventory.Policy, inv *inventory.Inventory, obs []audit.EndpointObservation, findings []audit.Finding,
	events []eventlog.Event, now time.Time) Data {
	d := Data{GeneratedAt: now, Policy: p, EndpointsTotal: len(obs), AgeBucketCounts: make([]int, len(AgeBuckets))}

	// ---- rotation history from the audit log ----------------------------------------------
	d.lastRotation = map[string]time.Time{}
	var durations []time.Duration
	succeeded, failed := 0, 0
	for _, e := range events {
		switch e.Action {
		case "ROTATE_COMPLETE":
			if e.Result != eventlog.ResultOK {
				continue
			}
			succeeded++
			row := RotationRow{When: e.Timestamp, Endpoint: e.Host, Result: "success", Tool: tool(e),
				OldFP: e.OldFingerprint, NewFP: e.NewFingerprint}
			if e.DurationMS > 0 {
				dur := time.Duration(e.DurationMS) * time.Millisecond
				durations = append(durations, dur)
				row.Duration = dur.Round(10 * time.Millisecond).String()
			}
			if e.Timestamp.After(d.lastRotation[e.Host]) {
				d.lastRotation[e.Host] = e.Timestamp
			}
			d.RecentRotations = append(d.RecentRotations, row)
		case "ROTATE_FAILED":
			row := RotationRow{When: e.Timestamp, Endpoint: e.Host, Result: "failed", Tool: tool(e),
				OldFP: e.OldFingerprint, NewFP: e.NewFingerprint, Error: e.Error,
				FailedStep: e.Details["failed_step"], RolledBack: e.Details["rolled_back"] == "true"}
			if strings.Contains(e.Error, "rollback drill") {
				row.Result = "drill"
				d.Drills++
			} else {
				failed++
			}
			d.RecentRotations = append(d.RecentRotations, row)
		case "ROTATE_ROLLBACK":
			if e.Result == eventlog.ResultOK {
				d.Rollbacks++
			}
		case "HOST_KEY_MISMATCH", "HOST_KEY_UNKNOWN", "SERVER_CERT_MISMATCH", "SERVER_CERT_UNKNOWN":
			d.HostKeyIncidents++
		}
	}
	d.RotationsAttempts = succeeded + failed
	d.RotationSuccess = -1
	if d.RotationsAttempts > 0 {
		d.RotationSuccess = float64(succeeded) / float64(d.RotationsAttempts)
	}
	if len(durations) > 0 {
		var sum time.Duration
		for _, x := range durations {
			sum += x
		}
		d.MeanRotation = (sum / time.Duration(len(durations))).Round(10 * time.Millisecond)
		d.MeanRotationText = fmt.Sprintf("%.1fs", d.MeanRotation.Seconds())
	}
	sort.SliceStable(d.RecentRotations, func(i, j int) bool { return d.RecentRotations[i].When.After(d.RecentRotations[j].When) })
	if len(d.RecentRotations) > 25 {
		d.RecentRotations = d.RecentRotations[:25]
	}

	// ---- findings ----------------------------------------------------------------------------
	d.Findings = findings
	errByEP, warnByEP := map[string]int{}, map[string]int{}
	byCode := map[audit.Code]int{}
	for _, f := range findings {
		if f.Severity == audit.SeverityError {
			errByEP[f.Endpoint]++
			byCode[f.Code]++
			d.ViolationsTotal++
		} else {
			warnByEP[f.Endpoint]++
		}
	}
	for _, c := range audit.AllCodes {
		if byCode[c] > 0 {
			d.ViolationsByCode = append(d.ViolationsByCode, CodeCount{c, byCode[c]})
		}
	}

	// ---- keys + endpoints --------------------------------------------------------------------
	for _, o := range obs {
		row := EndpointRow{Name: o.Endpoint, Errors: errByEP[o.Endpoint], Warnings: warnByEP[o.Endpoint]}
		if inv != nil {
			if e, err := inv.Endpoint(o.Endpoint); err == nil {
				row.Vendor, row.Contact, row.Window = e.Vendor, e.Contact, e.RotationWindow.String()
			}
		}
		if t, ok := d.lastRotation[o.Endpoint]; ok {
			row.LastRotation = t.Format("2006-01-02 15:04 UTC")
		}
		if o.ScanError != "" {
			row.Status, row.StatusClass, row.ScanError = "UNREACHABLE", "bad", o.ErrorKind
			d.Endpoints = append(d.Endpoints, row)
			continue
		}
		for _, k := range o.Keys {
			if k.ParseError != "" {
				continue
			}
			row.AuthorizedKeys++
			d.AuthorizedKeys++
			age := audit.AgeDays(k.Created, now)
			switch {
			case age <= 30:
				d.AgeBucketCounts[0]++
			case age <= 90:
				d.AgeBucketCounts[1]++
			default:
				d.AgeBucketCounts[2]++
			}
			if k.Managed {
				d.ManagedKeys++
				row.KeyType, row.KeyBits, row.KeyFingerprint = k.Type, k.Bits, k.Fingerprint
				row.KeyAgeDays, row.AgeSource = age, string(k.AgeSource)
				row.DaysUntilDue, row.dueHorizon = p.MaxKeyAgeDays-age, p.RotationDueWarningDays
				if k.Cert { // certificates are due when they expire, not at max_key_age_days
					row.DaysUntilDue, row.dueHorizon = int(k.NotAfter.Sub(now).Hours()/24), p.CertExpiryWarningDays
					row.AgeSource = "certificate expiry"
				}
				switch {
				case row.DaysUntilDue < 0:
					d.Overdue++
				case row.DaysUntilDue <= row.dueHorizon:
					d.DueSoon++
				}
			}
		}
		switch {
		case row.KeyFingerprint != "" && row.DaysUntilDue < 0:
			row.Status, row.StatusClass = "OVERDUE", "bad"
		case row.Errors > 0:
			row.Status, row.StatusClass = "VIOLATIONS", "bad"
		case row.KeyFingerprint != "" && row.DaysUntilDue <= row.dueHorizon:
			row.Status, row.StatusClass = "DUE", "warn"
		default:
			row.Status, row.StatusClass = "OK", "ok"
		}
		if row.Errors == 0 {
			d.EndpointsHealthy++
		}
		d.Endpoints = append(d.Endpoints, row)
	}

	// ---- chart data ------------------------------------------------------------------------
	var codeLabels []string
	var codeCounts []int
	for _, c := range d.ViolationsByCode {
		codeLabels = append(codeLabels, string(c.Code))
		codeCounts = append(codeCounts, c.Count)
	}
	var epLabels []string
	var epAge, epLeft []int
	for _, r := range d.Endpoints {
		if r.KeyFingerprint == "" {
			continue
		}
		epLabels = append(epLabels, r.Name)
		epAge = append(epAge, r.KeyAgeDays)
		epLeft = append(epLeft, r.DaysUntilDue)
	}
	d.chart = map[string]any{
		"ageLabels": AgeBuckets, "ageCounts": d.AgeBucketCounts,
		"codeLabels": nonNil(codeLabels), "codeCounts": nonNilInt(codeCounts),
		"epLabels": nonNil(epLabels), "epAge": nonNilInt(epAge), "epLeft": nonNilInt(epLeft),
		"maxAge": p.MaxKeyAgeDays,
	}
	b, _ := json.Marshal(d.chart)
	d.ChartJSON = template.JS(b)
	return d
}

func tool(e eventlog.Event) string {
	if t := e.Details["tool"]; t != "" {
		return t
	}
	return "keyrot"
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilInt(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

// Render writes the report as a self-contained HTML page (Chart.js from a pinned CDN URL; all
// numbers are also in plain HTML tables, so the page is complete without JavaScript).
func Render(w io.Writer, d Data) error {
	funcs := template.FuncMap{
		"pct": func(f float64) string {
			if f < 0 {
				return "–"
			}
			return fmt.Sprintf("%.0f%%", f*100)
		},
		"short": func(fp string) string {
			if len(fp) > 19 {
				return fp[:19] + "…"
			}
			return fp
		},
		"ts": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	}
	t, err := template.New("report.html.tmpl").Funcs(funcs).ParseFS(tmplFS, "report.html.tmpl")
	if err != nil {
		return err
	}
	return t.Execute(w, d)
}
