package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/program"
)

// The TUI is an operator console over the CLI: it runs this same binary as a subprocess for every
// action (audit --json, program --json, rotate, ...), so results, the inventory DB and the audit log
// are exactly what the CLI would produce.

func newTUICmd(g *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Terminal console: endpoint status, findings and programme, with dry run / rotate / simulate",
		Long: `tui shows every endpoint in the inventory with its audit findings and rotation programme status,
and runs actions against the selected endpoint. Every action is this binary run as a subprocess
(the same commands as the CLI), and its output streams into the output pane.

  up/down  select endpoint      r  refresh (audit + programme)
  d        dry run              R  rotate, with a live transfer job during the rotation
  A        rotate all           s  simulate 17,000 exchanges
  [ / ]    scroll output        q  quit`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			self, err := os.Executable()
			if err != nil {
				return err
			}
			base := []string{"-i", g.inventoryPath}
			if g.insecureLab {
				base = append(base, "--insecure-lab")
			}
			m := newTUIModel(inv,
				func() tea.Msg { return loadRows(self, base, inv) },
				func(a tuiAction) <-chan tea.Msg { return execAction(self, base, a) })
			_, err = tea.NewProgram(m, tea.WithAltScreen()).Run()
			return err
		},
	}
}

// ---------------------------------------------------------------- data

type tuiRow struct {
	Name, Vendor, Protocol, Window string
	Errors, Warnings               int
	Findings                       []audit.Finding
	Status                         string // programme status
	Due                            time.Time
	Note                           string
}

type refreshMsg struct {
	rows []tuiRow
	at   time.Time
	err  error
}

type lineMsg string

type doneMsg struct{ err error }

type tickMsg struct{}

// lastRun is the outcome of the most recent rotation of one endpoint in this console session,
// read from rotate's result lines (SUCCESS / SKIPPED / FAILED).
type lastRun struct {
	Status string // ROTATED, SKIPPED, FAILED, ROLLED BACK
	Detail string
	NewFP  string // fingerprint of the new credential after ROTATED
	At     time.Time
}

// noteResult updates runs from one line of rotate output. current is the endpoint the
// following detail lines ("  new key ...", "  rollback: OK ...") belong to.
func noteResult(runs map[string]lastRun, current *string, l string, now time.Time) {
	fields := strings.Fields(l)
	switch {
	case strings.HasPrefix(l, "SUCCESS  ") && len(fields) >= 2:
		*current = fields[1]
		runs[*current] = lastRun{Status: "ROTATED", Detail: strings.Join(fields[2:], " "), At: now}
	case strings.HasPrefix(l, "SKIPPED  ") && len(fields) >= 2:
		name, reason, _ := strings.Cut(strings.TrimPrefix(l, "SKIPPED  "), ": ")
		*current = ""
		runs[name] = lastRun{Status: "SKIPPED", Detail: reason, At: now}
	case strings.HasPrefix(l, "FAILED   ") && len(fields) >= 2:
		*current = fields[1]
		runs[*current] = lastRun{Status: "FAILED", Detail: strings.Join(fields[2:], " "), At: now}
	case *current != "" && strings.HasPrefix(l, "  new key  ") && len(fields) >= 3:
		r := runs[*current]
		r.NewFP = fields[2]
		runs[*current] = r
	case *current != "" && strings.HasPrefix(l, "  rollback: OK"):
		r := runs[*current]
		r.Status, r.Detail = "ROLLED BACK", r.Detail+"; rolled back, old credential verified"
		runs[*current] = r
	case *current != "" && strings.HasPrefix(l, "  error: "):
		r := runs[*current]
		r.Detail += " (" + strings.TrimPrefix(l, "  error: ") + ")"
		runs[*current] = r
	}
}

// tuiAction is one subprocess run, optionally with a live transfer job against `traffic` around it.
type tuiAction struct {
	label        string
	args         []string
	traffic      string
	refreshAfter bool
}

func buildRows(inv *inventory.Inventory, findings []audit.Finding, items []program.Item) []tuiRow {
	byItem := map[string]program.Item{}
	for _, it := range items {
		byItem[it.Endpoint] = it
	}
	rows := make([]tuiRow, 0, len(inv.Endpoints))
	for _, e := range inv.Endpoints {
		r := tuiRow{Name: e.Name, Vendor: e.Vendor, Protocol: e.Protocol, Window: e.RotationWindow.String()}
		if r.Protocol == "" {
			r.Protocol = inventory.ProtocolSFTP
		}
		for _, f := range findings {
			if f.Endpoint != e.Name {
				continue
			}
			r.Findings = append(r.Findings, f)
			if f.Severity == audit.SeverityError {
				r.Errors++
			} else {
				r.Warnings++
			}
		}
		if it, ok := byItem[e.Name]; ok {
			r.Status, r.Due, r.Note = string(it.Status), it.Due, it.Note
		}
		rows = append(rows, r)
	}
	return rows
}

func loadRows(self string, base []string, inv *inventory.Inventory) tea.Msg {
	var a auditOutput
	if err := runJSON(self, base, &a, "audit", "--json"); err != nil {
		return refreshMsg{err: err}
	}
	var items []program.Item
	if err := runJSON(self, base, &items, "program", "--json"); err != nil {
		return refreshMsg{err: err}
	}
	return refreshMsg{rows: buildRows(inv, a.Findings, items), at: time.Now()}
}

// runJSON runs a subcommand and decodes its stdout. Exit code 2 (violations / needs attention) is a
// result, not an error.
func runJSON(self string, base []string, v any, args ...string) error {
	c := exec.Command(self, append(append([]string{}, base...), args...)...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 2) {
		return fmt.Errorf("keyrot %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	if err := json.Unmarshal(out, v); err != nil {
		return fmt.Errorf("keyrot %s: bad JSON: %w", strings.Join(args, " "), err)
	}
	return nil
}

// execAction streams an action's combined output as lineMsg values, then a doneMsg.
func execAction(self string, base []string, a tuiAction) <-chan tea.Msg {
	ch := make(chan tea.Msg, 64)
	go func() {
		defer close(ch)
		var job *exec.Cmd
		var jobOut bytes.Buffer
		if a.traffic != "" {
			args := []string{"transfer", "--host", a.traffic, "--duration", "6s", "--interval", "50ms"}
			job = exec.Command(self, append(append([]string{}, base...), args...)...)
			job.Stdout, job.Stderr = &jobOut, &jobOut
			if err := job.Start(); err != nil {
				ch <- lineMsg("transfer job did not start: " + err.Error())
				job = nil
			} else {
				ch <- lineMsg("$ keyrot " + strings.Join(args, " ") + "   (live traffic in the background)")
				time.Sleep(time.Second)
			}
		}
		ch <- lineMsg("$ keyrot " + strings.Join(a.args, " "))
		err := stream(exec.Command(self, append(append([]string{}, base...), a.args...)...), ch)
		if job != nil {
			ch <- lineMsg("")
			ch <- lineMsg("waiting for the transfer job to finish...")
			_ = job.Wait()
			ch <- lineMsg("transfer job during the rotation:")
			for _, l := range strings.Split(strings.TrimSpace(jobOut.String()), "\n") {
				ch <- lineMsg("  " + l)
			}
		}
		ch <- doneMsg{err: err}
	}()
	return ch
}

func stream(c *exec.Cmd, ch chan<- tea.Msg) error {
	pr, pw := io.Pipe()
	c.Stdout, c.Stderr = pw, pw
	if err := c.Start(); err != nil {
		return err
	}
	waitErr := make(chan error, 1)
	go func() {
		err := c.Wait()
		_ = pw.Close()
		waitErr <- err
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ch <- lineMsg(sc.Text())
	}
	_, _ = io.Copy(io.Discard, pr)
	return <-waitErr
}

func waitFor(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return doneMsg{}
		}
		return msg
	}
}

// ---------------------------------------------------------------- model

type tuiModel struct {
	inv     *inventory.Inventory
	refresh func() tea.Msg
	start   func(tuiAction) <-chan tea.Msg

	rows        []tuiRow
	cursor      int
	refreshedAt time.Time
	err         string

	busy    string // what is running; empty when idle
	pending *tuiAction
	stream  <-chan tea.Msg
	confirm *tuiAction
	ticking bool
	frame   int

	out    []string
	scroll int // lines scrolled up from the bottom of the output

	runs    map[string]lastRun // this session's rotation outcomes, by endpoint
	runsFor string             // endpoint the next result detail line belongs to

	width, height int
}

func newTUIModel(inv *inventory.Inventory, refresh func() tea.Msg, start func(tuiAction) <-chan tea.Msg) tuiModel {
	m := tuiModel{inv: inv, refresh: refresh, start: start, width: 120, height: 40, busy: "loading", ticking: true,
		runs: map[string]lastRun{}}
	for _, e := range inv.Endpoints { // show the inventory immediately; findings arrive with the first refresh
		r := tuiRow{Name: e.Name, Vendor: e.Vendor, Protocol: e.Protocol, Window: e.RotationWindow.String()}
		if r.Protocol == "" {
			r.Protocol = inventory.ProtocolSFTP
		}
		m.rows = append(m.rows, r)
	}
	return m
}

func (m tuiModel) Init() tea.Cmd {
	return tea.Batch(m.refresh, tick())
}

func tick() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m tuiModel) selected() *tuiRow {
	if m.cursor < 0 || m.cursor >= len(m.rows) {
		return nil
	}
	return &m.rows[m.cursor]
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tickMsg:
		m.frame++
		if m.busy == "" && !m.refreshedAt.IsZero() {
			m.ticking = false
			return m, nil
		}
		m.ticking = true
		return m, tick()

	case refreshMsg:
		if m.stream == nil {
			m.busy = ""
		}
		if msg.err != nil {
			m.err = msg.err.Error()
			if m.refreshedAt.IsZero() {
				m.refreshedAt = time.Now() // stop the startup spinner
			}
			return m, nil
		}
		m.err, m.rows, m.refreshedAt = "", msg.rows, msg.at
		if m.cursor >= len(m.rows) {
			m.cursor = len(m.rows) - 1
		}
		return m, nil

	case lineMsg:
		m.out = append(m.out, string(msg))
		noteResult(m.runs, &m.runsFor, string(msg), time.Now())
		return m, waitFor(m.stream)

	case doneMsg:
		if m.stream == nil {
			return m, nil // stray message after the stream already finished
		}
		if msg.err != nil {
			code := ""
			var ee *exec.ExitError
			if errors.As(msg.err, &ee) {
				code = fmt.Sprintf(" (exit code %d)", ee.ExitCode())
			}
			m.out = append(m.out, "finished"+code)
		} else {
			m.out = append(m.out, "finished (exit code 0)")
		}
		m.stream = nil
		if m.pending != nil && m.pending.refreshAfter {
			m.pending = nil
			m.busy = "refreshing"
			cmd := tea.Batch(m.refresh, m.ensureTick())
			return m, cmd
		}
		m.pending, m.busy = nil, ""
		return m, nil

	case tea.KeyMsg:
		return m.key(msg.String())
	}
	return m, nil
}

func (m *tuiModel) ensureTick() tea.Cmd {
	if m.ticking {
		return nil
	}
	m.ticking = true
	return tick()
}

func (m tuiModel) key(k string) (tea.Model, tea.Cmd) {
	if k == "ctrl+c" {
		return m, tea.Quit
	}
	if m.confirm != nil {
		a := *m.confirm
		m.confirm = nil
		if k == "y" || k == "Y" {
			return m.run(a)
		}
		m.out = append(m.out, "cancelled: "+a.label)
		return m, nil
	}
	switch k {
	case "q":
		if m.stream != nil {
			m.out = append(m.out, "an action is running; wait for it to finish (ctrl+c to force quit)")
			return m, nil
		}
		return m, tea.Quit
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.rows)-1 {
			m.cursor++
		}
	case "[":
		m.scroll += 5
	case "]":
		m.scroll -= 5
		if m.scroll < 0 {
			m.scroll = 0
		}
	}
	if m.busy != "" {
		if strings.Contains("rdRAs", k) && len(k) == 1 {
			m.out = append(m.out, "busy: "+m.busy)
		}
		return m, nil
	}
	sel := m.selected()
	switch k {
	case "r":
		m.busy = "refreshing"
		cmd := tea.Batch(m.refresh, m.ensureTick())
		return m, cmd
	case "d":
		if sel != nil {
			return m.run(tuiAction{label: "dry run " + sel.Name, args: []string{"rotate", "--host", sel.Name, "--dry-run"}})
		}
	case "R":
		if sel != nil {
			m.confirm = &tuiAction{label: "rotate " + sel.Name + " (with live traffic)",
				args: []string{"rotate", "--host", sel.Name}, traffic: sel.Name, refreshAfter: true}
		}
	case "A":
		m.confirm = &tuiAction{label: "rotate ALL endpoints (concurrency 8)",
			args: []string{"rotate", "--all", "--concurrency", "8"}, refreshAfter: true}
	case "s":
		return m.run(tuiAction{label: "simulate 17,000 exchanges", args: []string{"simulate", "--endpoints", "17000"}})
	}
	return m, nil
}

func (m tuiModel) run(a tuiAction) (tea.Model, tea.Cmd) {
	m.out, m.scroll = nil, 0
	m.busy, m.pending = a.label, &a
	m.stream = m.start(a)
	cmd := tea.Batch(waitFor(m.stream), m.ensureTick())
	return m, cmd
}

// ---------------------------------------------------------------- view

var (
	stTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	stDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	stHead   = lipgloss.NewStyle().Bold(true)
	stSel    = lipgloss.NewStyle().Bold(true).Reverse(true)
	stRed    = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	stYellow = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	stGreen  = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	stCyan   = lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
	stPrompt = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("11"))
)

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func statusStyle(s string) lipgloss.Style {
	switch s {
	case string(program.Overdue), string(program.Unreachable):
		return stRed
	case string(program.AtRisk), string(program.NotifyNow):
		return stYellow
	case string(program.Scheduled):
		return stCyan
	case string(program.NotDue):
		return stGreen
	}
	return stDim
}

func runStyle(s string) lipgloss.Style {
	switch s {
	case "ROTATED":
		return stGreen
	case "SKIPPED", "ROLLED BACK":
		return stYellow
	case "FAILED":
		return stRed
	}
	return stDim
}

// findingsMention reports whether any finding is about the credential with fingerprint fp.
func findingsMention(fs []audit.Finding, fp string) bool {
	for _, f := range fs {
		if f.Fingerprint == fp {
			return true
		}
	}
	return false
}

func outputStyle(l string) lipgloss.Style {
	switch {
	case strings.Contains(l, "FAIL"), strings.Contains(l, "ERROR"), strings.Contains(l, "error:"):
		return stRed
	case strings.Contains(l, "SKIPPED"), strings.Contains(l, "AT_RISK"), strings.Contains(l, "NOTIFY_NOW"):
		return stYellow
	case strings.HasPrefix(l, "$ "):
		return stCyan
	case strings.Contains(l, "SUCCESS"), strings.Contains(l, " ok "), strings.HasSuffix(l, " ok"),
		strings.Contains(l, " 0 failed"):
		return stGreen
	}
	return lipgloss.NewStyle()
}

func cut(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	return string(r[:w-1]) + "…"
}

func pad(s string, w int) string {
	s = cut(s, w)
	if n := len([]rune(s)); n < w {
		s += strings.Repeat(" ", w-n)
	}
	return s
}

func (m tuiModel) View() string {
	w := m.width
	if w < 40 {
		w = 40
	}
	var b strings.Builder
	line := func(s string) { b.WriteString(s + "\n") }

	// header
	state := "refreshed " + m.refreshedAt.Format("15:04:05")
	if m.refreshedAt.IsZero() {
		state = "loading"
	}
	if m.busy != "" {
		state = spinner[m.frame%len(spinner)] + " " + m.busy
	}
	line(stTitle.Render("keyrot") + stDim.Render(fmt.Sprintf(" · key rotation console · %d endpoints · ", len(m.rows))) + state)
	if m.err != "" {
		line(stRed.Render(cut("error: "+m.err, w)))
	}
	line("")

	// endpoint table
	cols := []int{2, 11, 17, 6, 36, 14, 12, 11, 11}
	head := pad("", cols[0]) + pad("ENDPOINT", cols[1]) + pad("VENDOR", cols[2]) + pad("PROTO", cols[3]) +
		pad("WINDOW", cols[4]) + pad("FINDINGS", cols[5]) + pad("PROGRAMME", cols[6]) + pad("DUE", cols[7]) +
		pad("LAST RUN", cols[8])
	line(stHead.Render(cut(head, w)))
	for i, r := range m.rows {
		findings := "-"
		if !m.refreshedAt.IsZero() {
			switch {
			case r.Errors == 0 && r.Warnings == 0:
				findings = "clean"
			case r.Warnings == 0:
				findings = fmt.Sprintf("%d error", r.Errors)
			default:
				findings = fmt.Sprintf("%d err, %d warn", r.Errors, r.Warnings)
			}
		}
		due := "-"
		if !r.Due.IsZero() {
			due = r.Due.Format("2006-01-02")
		}
		status := r.Status
		if status == "" {
			status = "-"
		}
		marker := "  "
		if i == m.cursor {
			marker = "▸ "
		}
		left := pad(marker, cols[0]) + pad(r.Name, cols[1]) + pad(r.Vendor, cols[2]) + pad(r.Protocol, cols[3]) + pad(r.Window, cols[4])
		if i == m.cursor {
			left = stSel.Render(left)
		}
		fst := stGreen
		if r.Errors > 0 {
			fst = stRed
		} else if r.Warnings > 0 {
			fst = stYellow
		} else if findings == "-" {
			fst = stDim
		}
		run := m.runs[r.Name]
		runText := run.Status
		if runText == "" {
			runText = "-"
		}
		line(left + fst.Render(pad(findings, cols[5])) + statusStyle(status).Render(pad(status, cols[6])) + pad(due, cols[7]) +
			runStyle(run.Status).Render(pad(runText, cols[8])))
	}
	line("")

	// details of the selected endpoint
	used := 0
	if sel := m.selected(); sel != nil {
		line(stHead.Render(cut(fmt.Sprintf("%s · %s · window %s", sel.Name, sel.Vendor, sel.Window), w)))
		used++
		max := 5
		for i, f := range sel.Findings {
			if i == max {
				line(stDim.Render(fmt.Sprintf("  … %d more (keyrot audit --host %s)", len(sel.Findings)-max, sel.Name)))
				used++
				break
			}
			st := stYellow
			if f.Severity == audit.SeverityError {
				st = stRed
			}
			line(st.Render(pad("  "+string(f.Severity), 10)+pad(string(f.Code), 15)) + cut(f.Detail, w-25))
			used++
		}
		if len(sel.Findings) == 0 && !m.refreshedAt.IsZero() {
			line(stGreen.Render("  no findings"))
			used++
		}
		if sel.Note != "" {
			line(statusStyle(sel.Status).Render(cut("  programme: "+sel.Note, w)))
			used++
		}
		if run, ok := m.runs[sel.Name]; ok {
			text := fmt.Sprintf("  last run %s: %s", run.At.Format("15:04:05"), run.Status)
			if run.Detail != "" {
				text += " · " + run.Detail
			}
			line(runStyle(run.Status).Render(cut(text, w)))
			used++
			if run.Status == "ROTATED" && run.NewFP != "" && len(sel.Findings) > 0 && !findingsMention(sel.Findings, run.NewFP) {
				line(stYellow.Render(cut("  our credential was rotated; the findings above are about other credentials, not ours: they need a person", w)))
				used++
			}
		}
	}
	line("")

	// output pane
	header := 3 + len(m.rows) + 2
	if m.err != "" {
		header++
	}
	avail := m.height - header - used - 1 - 3 // separator, footer, slack
	if avail < 3 {
		avail = 3
	}
	title := "output"
	if m.scroll > 0 {
		title += fmt.Sprintf(" (scrolled up %d; ] to go down)", m.scroll)
	}
	line(stDim.Render(cut("── "+title+" "+strings.Repeat("─", w), w)))
	end := len(m.out) - m.scroll
	if end < 0 {
		end = 0
	}
	start := end - avail
	if start < 0 {
		start = 0
	}
	for _, l := range m.out[start:end] {
		line(outputStyle(l).Render(cut(l, w)))
	}
	for i := end - start; i < avail; i++ {
		line("")
	}

	// footer
	if m.confirm != nil {
		line(stPrompt.Render(cut(" "+m.confirm.label+"?  y = yes, any other key = cancel ", w)))
	} else {
		line(stDim.Render(cut("↑/↓ select · r refresh · d dry run · R rotate (live traffic) · A rotate all · s simulate 17k · [ ] scroll · q quit", w)))
	}
	return b.String()
}
