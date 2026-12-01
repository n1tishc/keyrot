// Package audit evaluates observed SSH keys against the key policy.
//
// Evaluate is a pure function of (policy, clock, observations) so the policy engine can be unit
// tested without any network or database.
package audit

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/n1tishc/keyrot/internal/inventory"
)

// Severity of a finding. Only SeverityError makes `keyrot audit` exit non-zero.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Code identifies the kind of finding.
type Code string

const (
	WeakAlgorithm       Code = "WEAK_ALGORITHM"       // key type not allowed by policy
	WeakKeySize         Code = "WEAK_KEY_SIZE"        // RSA modulus below policy minimum
	KeyTooOld           Code = "KEY_TOO_OLD"          // older than max_key_age_days
	RotationDue         Code = "ROTATION_DUE"         // will exceed max age within the warning horizon
	UnknownKey          Code = "UNKNOWN_KEY"          // on the server but not managed/approved in inventory
	DuplicateKey        Code = "DUPLICATE_KEY"        // same key authorized on more than one endpoint
	UnparseableKey      Code = "UNPARSEABLE_KEY"      // garbage line in authorized_keys
	InsecurePermissions Code = "INSECURE_PERMISSIONS" // ~/.ssh or authorized_keys group/world-writable
	ScanFailed          Code = "SCAN_FAILED"          // endpoint could not be audited at all
)

// AllCodes lists codes in display order.
var AllCodes = []Code{ScanFailed, InsecurePermissions, UnknownKey, WeakAlgorithm, WeakKeySize, KeyTooOld,
	DuplicateKey, UnparseableKey, RotationDue}

// AgeSource says where a key's creation date came from.
type AgeSource string

const (
	AgeFromComment   AgeSource = "comment"    // created=YYYY-MM-DD tag
	AgeFromFirstSeen AgeSource = "first_seen" // first time keyrot observed it (lower bound)
)

// KeyObservation is one authorized key on one endpoint, as seen by a scan.
type KeyObservation struct {
	Line        int
	Fingerprint string
	Type        string
	Bits        int
	Comment     string
	Created     time.Time
	AgeSource   AgeSource
	Managed     bool   // the key keyrot currently authenticates with for this endpoint
	ApprovedBy  string // non-empty if listed in extra_authorized_keys (owner)
	ParseError  string
}

// PathMode is the observed mode of a path StrictModes cares about.
type PathMode struct {
	Path string
	Mode uint32 // permission bits
}

// EndpointObservation is everything a scan learned about one endpoint.
type EndpointObservation struct {
	Endpoint  string
	Account   string
	Keys      []KeyObservation
	Modes     []PathMode // home, ~/.ssh, ~/.ssh/authorized_keys (if the scan collected them)
	ScanError string     // non-empty if the endpoint could not be scanned
	ErrorKind string     // HOST_KEY_MISMATCH, AUTH_FAILED, UNREACHABLE, ...
}

// Finding is a single policy violation or warning.
type Finding struct {
	Severity    Severity `json:"severity"`
	Code        Code     `json:"code"`
	Endpoint    string   `json:"endpoint"`
	Account     string   `json:"account"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation"`
}

// AgeDays returns whole days between created and now.
func AgeDays(created, now time.Time) int {
	if created.IsZero() || now.Before(created) {
		return 0
	}
	return int(now.Sub(created).Hours() / 24)
}

// Evaluate checks every observation against the policy and returns findings sorted by
// endpoint, severity and code.
func Evaluate(p inventory.Policy, now time.Time, obs []EndpointObservation) []Finding {
	var out []Finding

	// fingerprint -> endpoints it is authorized on (for duplicate detection)
	where := map[string][]string{}
	for _, e := range obs {
		for _, k := range e.Keys {
			if k.Fingerprint != "" && !slices.Contains(where[k.Fingerprint], e.Endpoint) {
				where[k.Fingerprint] = append(where[k.Fingerprint], e.Endpoint)
			}
		}
	}

	for _, e := range obs {
		f := func(sev Severity, code Code, fp, detail, fix string) {
			out = append(out, Finding{sev, code, e.Endpoint, e.Account, fp, detail, fix})
		}

		if e.ScanError != "" {
			kind := e.ErrorKind
			if kind == "" {
				kind = "ERROR"
			}
			f(SeverityError, ScanFailed, "", fmt.Sprintf("%s: %s", kind, e.ScanError), scanRemediation(kind))
			continue
		}

		for _, m := range e.Modes {
			if m.Mode&0o022 != 0 {
				f(SeverityError, InsecurePermissions, "",
					fmt.Sprintf("%s is mode %#o (group/world-writable); sshd StrictModes will refuse every key for this account", m.Path, m.Mode),
					fmt.Sprintf("chmod go-w %s (expected 0700 for ~/.ssh, 0600 for authorized_keys)", m.Path))
			}
		}

		for _, k := range e.Keys {
			if k.ParseError != "" {
				f(SeverityWarning, UnparseableKey, "", fmt.Sprintf("line %d: %s", k.Line, k.ParseError),
					"remove or fix the malformed line in authorized_keys")
				continue
			}
			label := keyLabel(k)

			if !k.Managed && k.ApprovedBy == "" {
				f(SeverityError, UnknownKey, k.Fingerprint,
					fmt.Sprintf("%s is authorized but is not keyrot's key for this endpoint and not in extra_authorized_keys", label),
					"identify the owner; revoke it, or document it under extra_authorized_keys in inventory.yaml")
			}

			if !slices.Contains(p.AllowedKeyTypes, k.Type) {
				f(SeverityError, WeakAlgorithm, k.Fingerprint,
					fmt.Sprintf("%s uses %s, which policy does not allow (allowed: %s)", label, k.Type, strings.Join(p.AllowedKeyTypes, ", ")),
					"rotate to an ed25519 key")
			} else if k.Type == "ssh-rsa" && k.Bits < p.MinRSABits {
				f(SeverityError, WeakKeySize, k.Fingerprint,
					fmt.Sprintf("%s is below the policy minimum of RSA-%d", label, p.MinRSABits),
					"rotate to an ed25519 key")
			}

			age := AgeDays(k.Created, now)
			switch {
			case age > p.MaxKeyAgeDays:
				f(SeverityError, KeyTooOld, k.Fingerprint,
					fmt.Sprintf("%s is %d days old (created %s, from %s); max is %d", label, age,
						k.Created.Format(time.DateOnly), k.AgeSource, p.MaxKeyAgeDays),
					"rotate now: keyrot rotate --host "+e.Endpoint)
			case k.Managed && age > p.MaxKeyAgeDays-p.RotationDueWarningDays:
				f(SeverityWarning, RotationDue, k.Fingerprint,
					fmt.Sprintf("%s is %d days old; reaches max age (%d) in %d day(s)", label, age, p.MaxKeyAgeDays,
						p.MaxKeyAgeDays-age),
					"schedule rotation inside the vendor's rotation window")
			}

			if eps := where[k.Fingerprint]; len(eps) > 1 {
				others := slices.DeleteFunc(slices.Clone(eps), func(s string) bool { return s == e.Endpoint })
				f(SeverityError, DuplicateKey, k.Fingerprint,
					fmt.Sprintf("%s is also authorized on %s; one compromise exposes every vendor that trusts it", label, strings.Join(others, ", ")),
					"use a distinct key per vendor endpoint")
			}
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.Severity != b.Severity {
			return a.Severity == SeverityError
		}
		return slices.Index(AllCodes, a.Code) < slices.Index(AllCodes, b.Code)
	})
	return out
}

// HasErrors reports whether any finding is error severity.
func HasErrors(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Severity == SeverityError })
}

// CountByCode tallies findings per code.
func CountByCode(fs []Finding) map[Code]int {
	m := map[Code]int{}
	for _, f := range fs {
		m[f.Code]++
	}
	return m
}

func keyLabel(k KeyObservation) string {
	c := k.Comment
	if c == "" {
		c = "(no comment)"
	}
	return fmt.Sprintf("%s-%d %q", shortType(k.Type), k.Bits, c)
}

func shortType(t string) string {
	switch t {
	case "ssh-rsa":
		return "RSA"
	case "ssh-ed25519":
		return "ED25519"
	case "ssh-dss":
		return "DSA"
	}
	if strings.HasPrefix(t, "ecdsa-") {
		return "ECDSA"
	}
	return t
}

func scanRemediation(kind string) string {
	switch kind {
	case "HOST_KEY_MISMATCH":
		return "do NOT connect. Confirm the new host key fingerprint with the vendor out of band, then: keyrot hostkey accept"
	case "HOST_KEY_UNKNOWN":
		return "obtain the vendor's host key fingerprint out of band and add it to known_hosts"
	case "AUTH_FAILED":
		return "check sshd logs on the vendor side; common cause: StrictModes rejecting bad ~/.ssh permissions (see docs/RUNBOOK.md)"
	case "UNREACHABLE":
		return "check DNS, firewall/allow-listing of our egress IP, and that the vendor's SFTP service is up"
	}
	return "see docs/RUNBOOK.md troubleshooting"
}
