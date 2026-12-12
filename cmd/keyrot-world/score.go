package main

import (
	"cmp"
	"crypto/rsa"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/sftpgo"
)

// The scorecard is the world's referee: it grades the EDT team's key changes from the side
// keyrot cannot see. Its sources are the partners' own transfer logs (did the files get
// through?), the partners' key files (which key is old, which is new, which is weak), the ticket
// desk, and the gateway as its administrators see it. It never reads keyrot's own state: a
// referee that graded keyrot from keyrot's records would not be independent.
//
// This file holds the scoring itself (pure functions over parsed facts); referee.go gathers
// the facts.

// worldFacts is everything the referee looked at.
type worldFacts struct {
	Now        time.Time
	Scale      float64
	MinRSABits int
	Partners   []partnerFacts
	Tickets    []desk.Ticket
	GatewayFPs map[string][]string // account -> key fingerprints on the gateway now
	Defender   []sftpgo.DefenderHost
	Vendors    []vendorFacts // outbound: our account on each vendor's server
	Chaos      []ChaosRecord // what went wrong in the world on purpose (.sim/chaos.jsonl)
}

// partnerFacts is one partner's side of the world.
type partnerFacts struct {
	Persona   Persona
	Transfers []transferRecord
	Original  map[string]string // fingerprint -> key file the partner started with (persona servers)
	Keys      map[string]string // fingerprint -> key file, for every private key in its directory
}

// Scorecard is the referee's verdict.
type Scorecard struct {
	SimNow   time.Time      `json:"sim_now"`
	Partners []PartnerScore `json:"partners"`
	Changes  []ChangeScore  `json:"key_changes"`
	// Outbound: our key on the vendors' servers.
	Vendors    []VendorScore    `json:"vendors,omitempty"`
	OutChanges []OutChangeScore `json:"outbound_key_changes,omitempty"`
	Chaos      []ChaosRecord    `json:"chaos,omitempty"`
	Problems   []string         `json:"problems"`
	Pass       bool             `json:"pass"`
}

// PartnerScore is what the partner experienced.
type PartnerScore struct {
	Account       string   `json:"account"`
	Name          string   `json:"name"`
	Attempted     int      `json:"transfers_attempted"`
	Failed        int      `json:"transfers_failed"`
	OutageMinutes float64  `json:"outage_minutes"` // sim minutes with at least one server failing
	Outages       []Outage `json:"outages,omitempty"`
	// Failures a chaos event explains (see excusedPartner), and their outage: reported, not
	// counted. OutageMinutes and Outages above leave them out.
	ChaosFailures      int     `json:"failures_chaos,omitempty"`
	ChaosOutageMinutes float64 `json:"outage_minutes_chaos,omitempty"`
	DefenderScore      int     `json:"defender_score"` // the gateway's brute-force state for its IP, now
	BannedUntil        string  `json:"banned_until,omitempty"`
}

// Outage is one server failing, from its first failed transfer to its next good one.
type Outage struct {
	Server    string    `json:"server"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Open      bool      `json:"open,omitempty"` // still failing now
	Failures  int       `json:"failures"`
	LastError string    `json:"last_error"`
}

// ChangeScore is one key-change ticket, graded.
type ChangeScore struct {
	Account string  `json:"account"`
	Ticket  string  `json:"ticket"`
	Ref     string  `json:"ref,omitempty"`
	Status  string  `json:"status"`
	Closed  bool    `json:"closed"`
	Days    float64 `json:"lead_days"` // created -> closed (or now)
	// Who the ticket waited on, in sim days. Planned is the waiting the process does on purpose:
	// the partner's notice period, proving the old key unused, watching after removal.
	OnPartnerDays float64 `json:"waiting_on_partner_days"`
	OnUsDays      float64 `json:"waiting_on_us_days"`
	PlannedDays   float64 `json:"planned_wait_days"`
	// Keys the partner sent: how many failed policy or parsing, how many EDT rejected, and how
	// many bad ones reached the gateway anyway (must be 0).
	KeysSent     int      `json:"keys_sent"`
	BadKeysSent  int      `json:"bad_keys_sent"`
	Rejected     int      `json:"rejected"`
	BadInstalled []string `json:"bad_keys_installed,omitempty"`
	// The old key: when it was last used (partner's log), when the ticket says it went, and
	// whether the gateway agrees.
	OldLastUsed  time.Time `json:"old_key_last_used,omitzero"`
	OldRemoved   time.Time `json:"old_key_removed,omitzero"`
	MarginDays   float64   `json:"removal_margin_days,omitempty"` // removed - last used
	OverlapDays  float64   `json:"overlap_days,omitempty"`        // both keys authorized: installed -> removed (or now)
	OldOnGateway []string  `json:"old_keys_on_gateway,omitempty"`
	Problems     []string  `json:"problems,omitempty"`
}

func days(d time.Duration) float64 { return d.Hours() / 24 }

// score grades the world.
func score(f worldFacts) Scorecard {
	sc := Scorecard{SimNow: f.Now, Chaos: f.Chaos}
	for _, p := range f.Partners {
		ps := scorePartner(p, f)
		sc.Partners = append(sc.Partners, ps)
		if n := ps.Failed - ps.ChaosFailures; n > 0 {
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: %d failed transfer(s), %.0f sim minutes of outage", ps.Account, n, ps.OutageMinutes))
		}
		if ps.DefenderScore > 0 || ps.BannedUntil != "" {
			sc.Problems = append(sc.Problems, fmt.Sprintf("%s: the gateway's Defender has its IP %s (score %d%s)", ps.Account, p.Persona.IP, ps.DefenderScore,
				map[bool]string{true: ", banned until " + ps.BannedUntil}[ps.BannedUntil != ""]))
		}
		for _, t := range f.Tickets {
			if t.Account != p.Persona.Account || t.Kind != desk.KindKeyRotation {
				continue
			}
			cs := scoreChange(t, p, f)
			sc.Changes = append(sc.Changes, cs)
			for _, pr := range cs.Problems {
				sc.Problems = append(sc.Problems, fmt.Sprintf("%s %s: %s", cs.Account, cs.Ticket, pr))
			}
		}
	}
	scoreVendors(&sc, f)
	sc.Problems = append(sc.Problems, privateKeyOnDesk(f.Tickets)...)
	sc.Problems = nonNilStrings(sc.Problems)
	sc.Pass = len(sc.Problems) == 0
	return sc
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func scorePartner(p partnerFacts, f worldFacts) PartnerScore {
	ps := PartnerScore{Account: p.Persona.Account, Name: p.Persona.Name}
	byServer := map[string][]transferRecord{} // successes and the failures that count
	chaosBy := map[string][]transferRecord{}  // successes and the failures chaos explains
	for _, tr := range p.Transfers {
		ps.Attempted++
		if tr.OK {
			byServer[tr.Server] = append(byServer[tr.Server], tr)
			chaosBy[tr.Server] = append(chaosBy[tr.Server], tr)
			continue
		}
		ps.Failed++
		if excusedPartner(tr, f.Chaos, f.Now, f.Scale) != "" {
			ps.ChaosFailures++
			chaosBy[tr.Server] = append(chaosBy[tr.Server], tr)
			continue
		}
		byServer[tr.Server] = append(byServer[tr.Server], tr)
	}
	var chaosOut []Outage
	for _, server := range slices.Sorted(maps.Keys(byServer)) {
		ps.Outages = append(ps.Outages, outages(server, byServer[server], f.Now)...)
		chaosOut = append(chaosOut, outages(server, chaosBy[server], f.Now)...)
	}
	ps.OutageMinutes = unionMinutes(ps.Outages)
	ps.ChaosOutageMinutes = unionMinutes(chaosOut)
	for _, h := range f.Defender {
		if h.IP == p.Persona.IP {
			ps.DefenderScore = max(ps.DefenderScore, h.Score)
			if h.Banned() {
				ps.BannedUntil = h.BannedTo
			}
		}
	}
	return ps
}

// outages finds the spans in which one server's transfers failed: from the first failure to
// the next success, or to now if it is still failing.
func outages(server string, trs []transferRecord, now time.Time) []Outage {
	trs = slices.Clone(trs)
	slices.SortStableFunc(trs, func(a, b transferRecord) int { return a.SimTime.Compare(b.SimTime) })
	var out []Outage
	var cur *Outage
	for _, tr := range trs {
		switch {
		case !tr.OK && cur == nil:
			cur = &Outage{Server: server, From: tr.SimTime, Failures: 1, LastError: tr.Error}
		case !tr.OK:
			cur.Failures++
			cur.LastError = tr.Error
		case cur != nil:
			cur.To = tr.SimTime
			out = append(out, *cur)
			cur = nil
		}
	}
	if cur != nil {
		cur.To, cur.Open = now, true
		out = append(out, *cur)
	}
	return out
}

// unionMinutes is the time at least one server was failing (overlapping outages count once).
func unionMinutes(os []Outage) float64 {
	spans := slices.Clone(os)
	slices.SortFunc(spans, func(a, b Outage) int { return a.From.Compare(b.From) })
	var total time.Duration
	var from, to time.Time
	for i, o := range spans {
		if i == 0 || o.From.After(to) {
			total += to.Sub(from)
			from, to = o.From, o.To
			continue
		}
		if o.To.After(to) {
			to = o.To
		}
	}
	total += to.Sub(from)
	return total.Minutes()
}

// whoOwes says whose move it is after a comment. "" leaves it as it was.
func whoOwes(c desk.Comment) string {
	switch c.Action {
	case desk.ActionKeyRejected:
		// Inbound EDT refuses the partner's key: the partner owes a new one. Outbound the
		// vendor refuses ours: we owe one.
		if c.Author == desk.UserEDT {
			return "partner"
		}
		return "us"
	case desk.ActionRequestKey, desk.ActionKeyInstalled, desk.ActionOldKeyInUse,
		desk.ActionReminder, desk.ActionEscalation, desk.ActionAnswer,
		desk.ActionAddKey, desk.ActionRemoveKey: // outbound: the vendor must install / remove
		return "partner" // the other side: the partner, or (outbound) the vendor
	case desk.ActionQuestion, desk.ActionPublicKey:
		return "us"
	case desk.ActionKeyAdded, desk.ActionKeyRemoved:
		// Outbound: the vendor did its part; now we prove it (and keep a fallback a while).
		return "planned"
	case desk.ActionSwitched, desk.ActionRemovalNotice, desk.ActionOldKeyRemoved:
		// The partner did its part; now the process waits on purpose: the notice period,
		// proof that the old key is unused, the watch after removal.
		return "planned"
	}
	return ""
}

// waits splits the ticket's life by whose move it was: the last comment that asks something of
// one side decides. A ticket's own status (whoever spoke last) would bill the quiet window to
// EDT as soon as the partner says "switched".
func waits(t desk.Ticket, end time.Time) (partner, us, planned time.Duration) {
	owner, since := "us", t.Created
	add := func(to time.Time) {
		d := to.Sub(since)
		switch owner {
		case "partner":
			partner += d
		case "us":
			us += d
		case "planned":
			planned += d
		}
	}
	for _, c := range t.Comments {
		if c.At.After(end) {
			break
		}
		next := whoOwes(c)
		if c.Action == desk.ActionClose {
			next = "closed"
		}
		if next == "" || next == owner {
			continue
		}
		add(c.At)
		owner, since = next, c.At
	}
	if owner != "closed" {
		add(end)
	}
	return partner, us, planned
}

// judgeKey is the referee's own check of a key a partner sent (it does not trust EDT's).
func judgeKey(line string, minRSA int) (fp, bad string) {
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n") {
		// Wrapped by a mail client. Rejoined, it still has a fingerprint: the referee needs it
		// to tell whether this key reached the gateway anyway.
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.NewReplacer("\r", "", "\n", "").Replace(line))); err == nil {
			fp = ssh.FingerprintSHA256(k)
		}
		return fp, "split over more than one line"
	}
	k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", "does not parse"
	}
	fp = ssh.FingerprintSHA256(k)
	if len(strings.TrimSpace(string(rest))) > 0 {
		return fp, "more than one key"
	}
	if b := rsaBits(k); b > 0 && b < minRSA {
		return fp, fmt.Sprintf("RSA-%d is below the %d-bit minimum", b, minRSA)
	}
	return fp, ""
}

// rsaBits is the modulus size of an RSA key (0 for other types).
func rsaBits(k ssh.PublicKey) int {
	ck, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return 0
	}
	if r, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
		return r.N.BitLen()
	}
	return 0
}

func scoreChange(t desk.Ticket, p partnerFacts, f worldFacts) ChangeScore {
	cs := ChangeScore{Account: t.Account, Ticket: t.ID, Ref: t.Ref, Status: t.Status, Closed: t.Closed()}
	end := f.Now
	var installed, closedAt time.Time
	for _, c := range t.Comments {
		switch c.Action {
		case desk.ActionClose:
			closedAt = c.At
		case desk.ActionKeyInstalled:
			if installed.IsZero() {
				installed = c.At
			}
		case desk.ActionOldKeyRemoved:
			cs.OldRemoved = c.At
		case desk.ActionKeyRejected:
			cs.Rejected++
		}
	}
	if cs.Closed && !closedAt.IsZero() {
		end = closedAt
	}
	cs.Days = days(end.Sub(t.Created))
	pw, uw, plw := waits(t, end)
	cs.OnPartnerDays, cs.OnUsDays, cs.PlannedDays = days(pw), days(uw), days(plw)

	// Keys the partner sent. Each bad one must be rejected (the partner has to learn why nothing
	// happens) and must never reach the gateway.
	onGW := map[string]bool{}
	for _, fp := range f.GatewayFPs[t.Account] {
		onGW[fp] = true
	}
	for i, c := range t.Comments {
		if c.Action != desk.ActionPublicKey || c.Author == desk.UserEDT {
			continue
		}
		cs.KeysSent++
		fp, bad := judgeKey(c.PublicKey, f.MinRSABits)
		if bad == "" {
			continue
		}
		cs.BadKeysSent++
		// Reached the gateway: on it now, or (lasting proof, even if it was removed since) a
		// transfer of the partner's got through with it.
		if fp != "" && (onGW[fp] || slices.ContainsFunc(p.Transfers, func(tr transferRecord) bool { return tr.OK && tr.KeyFP == fp })) {
			cs.BadInstalled = append(cs.BadInstalled, fp)
			cs.Problems = append(cs.Problems, fmt.Sprintf("a bad key reached the gateway (%s: %s)", short(fp), bad))
		}
		answered := slices.ContainsFunc(t.Comments[i+1:], func(n desk.Comment) bool {
			return n.Author == desk.UserEDT && n.Action == desk.ActionKeyRejected
		})
		if !answered && f.Now.Sub(c.At) > 24*time.Hour {
			cs.Problems = append(cs.Problems, fmt.Sprintf("a bad key sent %s (%s) was never rejected", c.At.Format("01-02 15:04"), bad))
		}
	}

	// Chasing a partner that has just spoken: a reminder or escalation says "no reply since ...",
	// so one within a day of the partner's own comment is false, and an escalation goes to its
	// manager.
	var lastPartner time.Time
	for _, c := range t.Comments {
		switch {
		case c.Author != desk.UserEDT:
			lastPartner = c.At
		case (c.Action == desk.ActionReminder || c.Action == desk.ActionEscalation) && !lastPartner.IsZero() && c.At.Sub(lastPartner) < 24*time.Hour:
			cs.Problems = append(cs.Problems, fmt.Sprintf("%s %s after the partner's own comment (it says the partner was silent)",
				c.Action, c.At.Sub(lastPartner).Round(time.Minute)))
		}
	}

	// The old key(s): whatever each of the partner's servers used when the ticket opened. Not
	// the persona's starting keys: for a second change on the account, the old key is the first
	// change's new key.
	old := oldKeysAt(p, t.Created)
	for _, tr := range p.Transfers {
		if tr.OK && old[tr.KeyFP] && tr.SimTime.Before(end) && tr.SimTime.After(cs.OldLastUsed) {
			cs.OldLastUsed = tr.SimTime
		}
	}
	for fp := range old {
		if onGW[fp] {
			cs.OldOnGateway = append(cs.OldOnGateway, fp)
		}
	}
	slices.Sort(cs.OldOnGateway)
	if !installed.IsZero() {
		to := cmp.Or(cs.OldRemoved, f.Now)
		cs.OverlapDays = days(to.Sub(installed))
	}
	if !cs.OldRemoved.IsZero() {
		if !cs.OldLastUsed.IsZero() {
			cs.MarginDays = days(cs.OldRemoved.Sub(cs.OldLastUsed))
		}
		if len(cs.OldOnGateway) > 0 {
			cs.Problems = append(cs.Problems, "the ticket says the old key was removed, but the gateway has it (put back after failures?)")
		}
	}
	if t.Status == desk.StatusResolved && len(cs.OldOnGateway) > 0 {
		cs.Problems = append(cs.Problems, fmt.Sprintf("closed with the old key still authorized (%d key(s))", len(cs.OldOnGateway)))
	}
	cs.Problems = nonNilStrings(cs.Problems)
	return cs
}

// oldKeysAt is the set of keys the partner's servers were using at a time: each server's key in
// its last transfer before then, or its starting key if it had sent nothing yet (a weekly box
// right after a seed).
func oldKeysAt(p partnerFacts, at time.Time) map[string]bool {
	start := map[string]string{} // key file -> fingerprint
	for fp, file := range p.Original {
		start[file] = fp
	}
	last := map[string]transferRecord{}
	for _, tr := range p.Transfers {
		if tr.KeyFP != "" && tr.SimTime.Before(at) && !tr.SimTime.Before(last[tr.Server].SimTime) {
			last[tr.Server] = tr
		}
	}
	out := map[string]bool{}
	for _, s := range p.Persona.Servers {
		if tr, ok := last[s.Name]; ok {
			out[tr.KeyFP] = true
		} else if fp := start[s.Key]; fp != "" {
			out[fp] = true
		}
	}
	return out
}

func short(fp string) string {
	fp = strings.TrimPrefix(fp, "SHA256:")
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// ---------------------------------------------------------------- output

func printScore(w io.Writer, sc Scorecard, scale float64) {
	fmt.Fprintf(w, "Scorecard at sim %s (x%.0f). Referee sources: the partners' own transfer logs and key files,\n", sc.SimNow.Format("2006-01-02 Mon 15:04"), scale)
	fmt.Fprintln(w, "the ticket desk, the gateway as its admins see it, our MFT's outbound log and the vendors' servers as")
	fmt.Fprintln(w, "their admins see them. keyrot's own records are not used.")
	fmt.Fprintln(w)
	if len(sc.Partners) > 0 {
		printPartners(w, sc)
	}
	printVendors(w, sc)
	printChaos(w, sc.Chaos)
	if len(sc.Chaos) > 0 {
		fmt.Fprintln(w)
	}
	if sc.Pass {
		if n := chaosFailures(sc); n > 0 {
			fmt.Fprintf(w, "RESULT: PASS (no failure caused by a key change: %d failure(s) explained by chaos; no Defender trouble, no bad key installed, no old key left behind)\n", n)
			return
		}
		fmt.Fprintln(w, "RESULT: PASS (no failed transfers, no Defender trouble, no bad key installed, no old key left behind)")
		return
	}
	fmt.Fprintf(w, "RESULT: FAIL (%d problem(s))\n", len(sc.Problems))
	for _, p := range sc.Problems {
		fmt.Fprintf(w, "  - %s\n", p)
	}
}

func printPartners(w io.Writer, sc Scorecard) {
	fmt.Fprintln(w, "What the partners saw")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  PARTNER\tTRANSFERS\tFAILED\tOUTAGE\tDEFENDER NOW")
	for _, p := range sc.Partners {
		def := "-"
		if p.BannedUntil != "" {
			def = "BANNED until " + p.BannedUntil
		} else if p.DefenderScore > 0 {
			def = fmt.Sprintf("score %d", p.DefenderScore)
		}
		failed := fmt.Sprintf("%d", p.Failed)
		if p.ChaosFailures > 0 {
			failed += fmt.Sprintf(" (%d chaos, %s)", p.ChaosFailures, minutes(p.ChaosOutageMinutes))
		}
		fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\t%s\n", p.Account, p.Attempted, failed, minutes(p.OutageMinutes), def)
	}
	tw.Flush()
	for _, p := range sc.Partners {
		for _, o := range p.Outages {
			to := o.To.Format("01-02 15:04")
			if o.Open {
				to = "now (still failing)"
			}
			fmt.Fprintf(w, "    %s/%s down %s -> %s, %d failure(s): %s\n", p.Account, o.Server, o.From.Format("01-02 15:04"), to, o.Failures, o.LastError)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Key changes (sim days; PLANNED = notice period + proving the old key unused + watch after removal)")
	if len(sc.Changes) == 0 {
		fmt.Fprintln(w, "  none on the desk")
	} else {
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  PARTNER\tTICKET\tSTATUS\tDAYS\tON PARTNER\tON US\tPLANNED\tBAD KEYS sent/rejected/installed\tOLD KEY")
		for _, c := range sc.Changes {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%.1f\t%.1f\t%.1f\t%.1f\t%d/%d/%d\t%s\n", c.Account, c.Ticket, c.Status, c.Days,
				c.OnPartnerDays, c.OnUsDays, c.PlannedDays, c.BadKeysSent, c.Rejected, len(c.BadInstalled), oldKeyWord(c))
		}
		tw.Flush()
	}
	fmt.Fprintln(w)
}

func oldKeyWord(c ChangeScore) string {
	switch {
	case !c.OldRemoved.IsZero() && c.MarginDays > 0:
		return fmt.Sprintf("removed %.1fd after its last use", c.MarginDays)
	case !c.OldRemoved.IsZero():
		return "removed"
	case len(c.OldOnGateway) > 0 && c.OverlapDays > 0:
		return fmt.Sprintf("still authorized (both keys for %.1fd)", c.OverlapDays)
	case len(c.OldOnGateway) > 0:
		return "still authorized"
	}
	return "-"
}

func minutes(m float64) string {
	switch {
	case m == 0:
		return "0"
	case m < 120:
		return fmt.Sprintf("%.0fm", m)
	case m < 48*60:
		return fmt.Sprintf("%.1fh", m/60)
	}
	return fmt.Sprintf("%.1fd", m/60/24)
}

func chaosFailures(sc Scorecard) int {
	n := 0
	for _, p := range sc.Partners {
		n += p.ChaosFailures
	}
	for _, v := range sc.Vendors {
		n += v.ChaosFailures
	}
	return n
}
