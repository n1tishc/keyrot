package inventory

import (
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestWindowAllows(t *testing.T) {
	// 2026-12-05 is a Saturday, 2026-12-01 a Tuesday.
	weekendNight := Window{Days: []string{"Sat", "Sun"}, Start: "02:00", End: "04:00", Timezone: "America/Chicago"}
	overnight := Window{Days: []string{"Fri"}, Start: "22:00", End: "02:00"} // UTC
	cases := []struct {
		name string
		w    Window
		t    string
		want bool
	}{
		{"empty window always", Window{}, "2026-12-01T12:00:00Z", true},
		{"weekend inside (Chicago 03:00 Sat)", weekendNight, "2026-12-05T09:00:00Z", true},
		{"weekend before start", weekendNight, "2026-12-05T07:59:00Z", false},
		{"end is exclusive", weekendNight, "2026-12-05T10:00:00Z", false},
		{"weekday at right time", weekendNight, "2026-12-01T09:00:00Z", false},
		{"overnight evening part", overnight, "2026-12-04T23:00:00Z", true},
		{"overnight after midnight belongs to Fri", overnight, "2026-12-05T01:30:00Z", true},
		{"overnight after midnight wrong day", overnight, "2026-12-04T01:30:00Z", false},
		{"overnight outside", overnight, "2026-12-04T12:00:00Z", false},
		{"days only", Window{Days: []string{"tuesday"}}, "2026-12-01T23:59:00Z", true},
		{"times only", Window{Start: "09:00", End: "17:00"}, "2026-12-01T08:59:00Z", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reason := c.w.Allows(at(c.t))
			if got != c.want {
				t.Fatalf("Allows(%s) = %v (%s), want %v", c.t, got, reason, c.want)
			}
			if !got && reason == "" {
				t.Error("refusal without reason")
			}
		})
	}
}

func TestWindowValidate(t *testing.T) {
	bad := []Window{
		{Days: []string{"Funday"}},
		{Start: "25:00"},
		{Timezone: "Mars/Olympus"},
	}
	for _, w := range bad {
		if w.Validate() == nil {
			t.Errorf("expected error for %+v", w)
		}
	}
	if err := (Window{Days: []string{"Mon", "Fri"}, Start: "01:00", End: "24:00", Timezone: "Europe/London"}).Validate(); err != nil {
		t.Error(err)
	}
}
