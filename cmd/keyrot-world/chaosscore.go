package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// The referee and chaos: a failure that a chaos event explains is the event's, not keyrot's.
// The test is narrow on purpose. A failure is excused only if its time falls in the event's
// reach and its error is the kind the event produces: never a failed login, which is what a
// bad key change produces. A key that keyrot removed too early still fails at authentication
// during a maintenance window, and still counts.

// chaosSlack is how far around an event's recorded span a failure still belongs to it: the
// runner records times to within its own tick, and a transfer that started just before the
// event can fail a timeout later. 15 real seconds, in sim time.
func chaosSlack(scale float64) time.Duration { return time.Duration(15*scale) * time.Second }

func within(t time.Time, e ChaosRecord, now time.Time, slack time.Duration) bool {
	to := e.To
	if to.IsZero() {
		to = now // still going on
	}
	return !t.Before(e.From.Add(-slack)) && !t.After(to.Add(slack))
}

func authFailure(errText string) bool {
	return strings.Contains(errText, "unable to authenticate")
}

// excusedPartner says which chaos event explains a partner's failed transfer ("" for none).
func excusedPartner(tr transferRecord, chaos []ChaosRecord, now time.Time, scale float64) string {
	if tr.OK || authFailure(tr.Error) {
		return ""
	}
	for _, e := range chaos {
		if e.Kind != ChaosGatewayHostKey {
			continue
		}
		// From the rebuild on, the partner's pinned host key no longer matches, until its
		// people accept the new one: however long that takes them, that is the event's.
		if !tr.SimTime.Before(e.From) && strings.Contains(tr.Error, "knownhosts: key mismatch") {
			return e.Kind
		}
		// While the gateway restarts: refused, reset, cut off.
		if within(tr.SimTime, e, now, chaosSlack(scale)) {
			return e.Kind
		}
	}
	return ""
}

// excusedVendor says which chaos event explains one of our failed transfers to a vendor.
func excusedVendor(t outlog.Transfer, vendor string, chaos []ChaosRecord, now time.Time, scale float64) string {
	if t.OK || t.ErrorKind == sshx.KindAuthFailed {
		return ""
	}
	for _, e := range chaos {
		if e.Kind == ChaosVendorMaintenance && e.Target == "vendor-"+vendor && within(t.SimTime, e, now, chaosSlack(scale)) {
			return e.Kind
		}
	}
	return ""
}

func printChaos(w io.Writer, chaos []ChaosRecord) {
	if len(chaos) == 0 {
		return
	}
	fmt.Fprintln(w, "\nChaos (the world's, not a key change; failures it explains are reported, not counted):")
	for _, e := range chaos {
		to := "still going on"
		if !e.To.IsZero() {
			to = e.To.Format("01-02 15:04")
		}
		fmt.Fprintf(w, "  %s %s on %s, %s -> %s: %s\n", e.From.Format("Mon"), e.Kind, e.Target, e.From.Format("01-02 15:04"), to, e.Note)
	}
}
