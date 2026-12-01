package inventory

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Window is the change window agreed with a vendor during which keys may be rotated.
// An empty window (no days, no times) means "any time".
//
//	rotation_window:
//	  days: [Sat, Sun]        # empty = every day
//	  start: "02:00"          # local time in `timezone`
//	  end:   "04:00"          # may be earlier than start for windows that cross midnight
//	  timezone: America/Chicago
type Window struct {
	Days     []string `yaml:"days"`
	Start    string   `yaml:"start"`
	End      string   `yaml:"end"`
	Timezone string   `yaml:"timezone"`
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// IsZero reports whether no window is configured.
func (w Window) IsZero() bool {
	return len(w.Days) == 0 && w.Start == "" && w.End == ""
}

// String renders the window for humans.
func (w Window) String() string {
	if w.IsZero() {
		return "any time"
	}
	days := "every day"
	if len(w.Days) > 0 {
		days = strings.Join(w.Days, ",")
	}
	tz := w.Timezone
	if tz == "" {
		tz = "UTC"
	}
	start, end := w.Start, w.End
	if start == "" {
		start = "00:00"
	}
	if end == "" {
		end = "24:00"
	}
	return fmt.Sprintf("%s %s-%s %s", days, start, end, tz)
}

// Validate checks the window definition.
func (w Window) Validate() error {
	for _, d := range w.Days {
		if _, ok := weekdays[strings.ToLower(d)[:min(3, len(d))]]; !ok || len(d) < 3 {
			return fmt.Errorf("rotation_window: unknown day %q", d)
		}
	}
	if _, err := w.location(); err != nil {
		return err
	}
	for _, t := range []string{w.Start, w.End} {
		if t == "" || t == "24:00" {
			continue
		}
		if _, err := parseClock(t); err != nil {
			return err
		}
	}
	return nil
}

// Allows reports whether t falls inside the window, with a reason when it does not.
// For windows crossing midnight (start > end) the day check applies to the day the window opened.
func (w Window) Allows(t time.Time) (bool, string) {
	if w.IsZero() {
		return true, ""
	}
	loc, err := w.location()
	if err != nil {
		return false, err.Error()
	}
	local := t.In(loc)
	start, end := 0, 24*60
	if w.Start != "" {
		start, _ = parseClock(w.Start)
	}
	if w.End != "" && w.End != "24:00" {
		end, _ = parseClock(w.End)
	}
	minute := local.Hour()*60 + local.Minute()

	windowDay := local.Weekday()
	inTime := false
	switch {
	case start <= end:
		inTime = minute >= start && minute < end
	case minute >= start: // overnight window, evening part
		inTime = true
	case minute < end: // overnight window, after midnight: it opened yesterday
		inTime = true
		windowDay = (windowDay + 6) % 7
	}
	if inTime && w.dayAllowed(windowDay) {
		return true, ""
	}
	return false, fmt.Sprintf("outside rotation window (%s); now %s", w, local.Format("Mon 15:04 MST"))
}

func (w Window) dayAllowed(d time.Weekday) bool {
	if len(w.Days) == 0 {
		return true
	}
	return slices.ContainsFunc(w.Days, func(s string) bool {
		return len(s) >= 3 && weekdays[strings.ToLower(s)[:3]] == d
	})
}

func (w Window) location() (*time.Location, error) {
	if w.Timezone == "" {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		return nil, fmt.Errorf("rotation_window: bad timezone %q: %w", w.Timezone, err)
	}
	return loc, nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("rotation_window: bad time %q (want HH:MM)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}
