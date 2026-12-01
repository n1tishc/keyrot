package awstransfer

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/transfer"

	"github.com/n1tishc/keyrot/internal/audit"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// AuditAPI adds user listing to API (satisfied by *transfer.Client).
type AuditAPI interface {
	API
	ListUsers(ctx context.Context, in *transfer.ListUsersInput, opts ...func(*transfer.Options)) (*transfer.ListUsersOutput, error)
}

// Metrics are the numbers the scheduled audit publishes to CloudWatch.
type Metrics struct {
	Users              int
	Keys               int
	KeysDueForRotation int // overdue + due within the warning horizon
	KeysOverdue        int
	PolicyViolations   int // error-severity findings
}

// AuditServer evaluates every user's keys on a Transfer Family server with the same policy
// engine as `keyrot audit`. Every registered key is treated as managed (there is no client side
// here to tell which one is in use); its age comes from a created= tag, else DateImported.
func AuditServer(ctx context.Context, api AuditAPI, serverID string, p inventory.Policy, now time.Time) (Metrics, []audit.Finding, error) {
	var m Metrics
	var obs []audit.EndpointObservation
	var token *string
	for {
		out, err := api.ListUsers(ctx, &transfer.ListUsersInput{ServerId: &serverID, NextToken: token})
		if err != nil {
			return m, nil, fmt.Errorf("transfer ListUsers: %w", err)
		}
		for _, u := range out.Users {
			user := aws.ToString(u.UserName)
			m.Users++
			keys, err := ListKeys(ctx, api, serverID, user)
			o := audit.EndpointObservation{Endpoint: serverID + "/" + user, Account: user}
			if err != nil {
				o.ScanError, o.ErrorKind = err.Error(), "API_ERROR"
			}
			for i, k := range keys {
				ko := audit.KeyObservation{Line: i + 1, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits,
					Comment: k.Comment, Managed: true, Created: k.Imported, AgeSource: audit.AgeFromFirstSeen}
				if k.Pub == nil {
					ko.ParseError = "unparseable key body"
				} else if t, ok := sshx.CreatedFromComment(k.Comment); ok {
					ko.Created, ko.AgeSource = t, audit.AgeFromComment
				}
				o.Keys = append(o.Keys, ko)
			}
			obs = append(obs, o)
		}
		if out.NextToken == nil {
			break
		}
		token = out.NextToken
	}

	findings := audit.Evaluate(p, now, obs)
	for _, o := range obs {
		for _, k := range o.Keys {
			if k.ParseError != "" {
				continue
			}
			m.Keys++
			age := audit.AgeDays(k.Created, now)
			if age > p.MaxKeyAgeDays {
				m.KeysOverdue++
			}
			if age > p.MaxKeyAgeDays-p.RotationDueWarningDays {
				m.KeysDueForRotation++
			}
		}
	}
	for _, f := range findings {
		if f.Severity == audit.SeverityError {
			m.PolicyViolations++
		}
	}
	return m, findings, nil
}
