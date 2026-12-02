package program

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// Notice renders the change notice for one item as a plain-text email (subject line first).
// It contains only public information: fingerprints, never key or certificate material.
func Notice(it Item, from string) string {
	var b strings.Builder
	cred := map[string]string{"ssh key": "SSH key", "client certificate": "client certificate"}[it.Credential]
	fmt.Fprintf(&b, "Subject: [Planned change] %s %s rotation for our account at %s - %s\n", strings.ToUpper(it.Protocol), cred, it.Vendor, windowLabel(it))
	fmt.Fprintf(&b, "To: %s\nFrom: %s\n\n", it.Contact, from)
	fmt.Fprintf(&b, "Hello %s team,\n\n", it.Vendor)
	fmt.Fprintf(&b, "As part of our scheduled credential rotation programme we will replace the %s our file\n", cred)
	fmt.Fprintf(&b, "transfers use to authenticate to you (endpoint %q, %s).\n\n", it.Endpoint, strings.ToUpper(it.Protocol))
	fmt.Fprintf(&b, "  When:            %s\n", windowLabel(it))
	fmt.Fprintf(&b, "  Agreed window:   %s\n", it.Window)
	fmt.Fprintf(&b, "  Current:         %s %s\n", cred, it.Fingerprint)
	fmt.Fprintf(&b, "  Reason:          due by %s (%s)\n", it.Due.UTC().Format(time.DateOnly), it.DueSource)
	fmt.Fprintf(&b, "  Your action:     %s\n\n", it.VendorAction)
	b.WriteString("How it works: the new credential is added next to the current one first, verified with a real\n")
	b.WriteString("test transfer, and only then is the old one removed and verified as rejected. Transfers keep\n")
	b.WriteString("working throughout; if any check fails, the change is rolled back automatically.\n\n")
	b.WriteString("Please reply to confirm the window, or propose another one within your change calendar.\n")
	b.WriteString("We will confirm completion with the new fingerprint once the change is done.\n\n")
	fmt.Fprintf(&b, "Regards,\n%s\n", from)
	return b.String()
}

func windowLabel(it Item) string {
	if it.PlannedEnd.IsZero() {
		return it.Planned.UTC().Format("Mon 2006-01-02 15:04 UTC") + " (any time that day)"
	}
	return fmt.Sprintf("%s - %s UTC", it.Planned.UTC().Format("Mon 2006-01-02 15:04"), it.PlannedEnd.UTC().Format("15:04"))
}

// ICS renders the scheduled rotations as an iCalendar file (RFC 5545) for the team calendar.
// Every item gets a stable UID (endpoint + planned day), so re-importing updates instead of
// duplicating.
func ICS(items []Item, now time.Time) []byte {
	var b bytes.Buffer
	w := func(line string) { b.WriteString(foldICS(line) + "\r\n") }
	w("BEGIN:VCALENDAR")
	w("VERSION:2.0")
	w("PRODID:-//keyrot//rotation programme//EN")
	w("CALSCALE:GREGORIAN")
	for _, it := range items {
		if it.Planned.IsZero() || it.Status == NotDue || it.Status == Unreachable {
			continue
		}
		end := it.PlannedEnd
		if end.IsZero() {
			end = it.Planned.Add(time.Hour)
		}
		w("BEGIN:VEVENT")
		w(fmt.Sprintf("UID:keyrot-%s-%s@keyrot", it.Endpoint, it.Planned.UTC().Format("20060102")))
		w("DTSTAMP:" + now.UTC().Format("20060102T150405Z"))
		w("DTSTART:" + it.Planned.UTC().Format("20060102T150405Z"))
		w("DTEND:" + end.UTC().Format("20060102T150405Z"))
		w(fmt.Sprintf("SUMMARY:%s", escICS(fmt.Sprintf("keyrot: rotate %s %s (%s) [%s]", it.Endpoint, it.Credential, it.Vendor, it.Status))))
		w(fmt.Sprintf("DESCRIPTION:%s", escICS(fmt.Sprintf(
			"Due %s (%s). Notify %s by %s. Current %s. Vendor action: %s. Run: keyrot rotate --host %s",
			it.Due.UTC().Format(time.DateOnly), it.DueSource, it.Contact, it.NotifyBy.UTC().Format(time.DateOnly),
			it.Fingerprint, it.VendorAction, it.Endpoint))))
		if !it.NotifyBy.IsZero() {
			w("BEGIN:VALARM")
			w("ACTION:DISPLAY")
			w("DESCRIPTION:" + escICS("Send the rotation notice to "+it.Vendor))
			w(fmt.Sprintf("TRIGGER:-PT%dH", int(it.Planned.Sub(it.NotifyBy).Hours())))
			w("END:VALARM")
		}
		w("END:VEVENT")
	}
	w("END:VCALENDAR")
	return b.Bytes()
}

func escICS(s string) string {
	r := strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`)
	return r.Replace(s)
}

// foldICS folds lines longer than 75 octets (RFC 5545 section 3.1).
func foldICS(line string) string {
	if len(line) <= 75 {
		return line
	}
	var b strings.Builder
	limit := 75 // first line; continuation lines start with a space, so they carry 74
	for len(line) > limit {
		cut := limit
		for cut > 0 && !utf8Start(line[cut]) { // never split a UTF-8 sequence
			cut--
		}
		b.WriteString(line[:cut] + "\r\n ")
		line = line[cut:]
		limit = 74
	}
	b.WriteString(line)
	return b.String()
}

func utf8Start(c byte) bool { return c&0xC0 != 0x80 }
