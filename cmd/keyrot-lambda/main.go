// Command keyrot-lambda is the scheduled (EventBridge Scheduler) audit of an AWS Transfer Family
// server. It runs keyrot's policy engine over every user's SSH keys and publishes CloudWatch
// metrics; an alarm fires when KeysDueForRotation > 0.
//
// Environment:
//
//	SERVER_ID                  Transfer Family server id (required)
//	METRIC_NAMESPACE           default "keyrot"
//	MAX_KEY_AGE_DAYS           default 90
//	ROTATION_DUE_WARNING_DAYS  default 14
//	MIN_RSA_BITS               default 3072
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/transfer"

	"github.com/n1tishc/keyrot/internal/awstransfer"
	"github.com/n1tishc/keyrot/internal/inventory"
)

type result struct {
	ServerID string              `json:"server_id"`
	Metrics  awstransfer.Metrics `json:"metrics"`
	Findings int                 `json:"findings"`
}

func handler(ctx context.Context, _ json.RawMessage) (result, error) {
	serverID := os.Getenv("SERVER_ID")
	if serverID == "" {
		return result{}, fmt.Errorf("SERVER_ID not set")
	}
	ns := envOr("METRIC_NAMESPACE", "keyrot")
	p := inventory.DefaultPolicy
	p.MaxKeyAgeDays = envInt("MAX_KEY_AGE_DAYS", p.MaxKeyAgeDays)
	p.RotationDueWarningDays = envInt("ROTATION_DUE_WARNING_DAYS", p.RotationDueWarningDays)
	p.MinRSABits = envInt("MIN_RSA_BITS", p.MinRSABits)

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return result{}, err
	}
	m, findings, err := awstransfer.AuditServer(ctx, transfer.NewFromConfig(cfg), serverID, p, time.Now().UTC())
	if err != nil {
		return result{}, err
	}
	for _, f := range findings {
		slog.Info("finding", "severity", f.Severity, "code", f.Code, "endpoint", f.Endpoint,
			"fingerprint", f.Fingerprint, "detail", f.Detail)
	}

	dim := []cwtypes.Dimension{{Name: aws.String("ServerId"), Value: aws.String(serverID)}}
	now := time.Now()
	datum := func(name string, v int) cwtypes.MetricDatum {
		return cwtypes.MetricDatum{MetricName: aws.String(name), Value: aws.Float64(float64(v)),
			Unit: cwtypes.StandardUnitCount, Dimensions: dim, Timestamp: &now}
	}
	_, err = cloudwatch.NewFromConfig(cfg).PutMetricData(ctx, &cloudwatch.PutMetricDataInput{
		Namespace: aws.String(ns),
		MetricData: []cwtypes.MetricDatum{
			datum("KeysDueForRotation", m.KeysDueForRotation),
			datum("KeysOverdue", m.KeysOverdue),
			datum("PolicyViolations", m.PolicyViolations),
			datum("KeysTotal", m.Keys),
		},
	})
	if err != nil {
		return result{}, fmt.Errorf("PutMetricData: %w", err)
	}
	slog.Info("audit complete", "server_id", serverID, "users", m.Users, "keys", m.Keys,
		"due", m.KeysDueForRotation, "overdue", m.KeysOverdue, "violations", m.PolicyViolations)
	return result{ServerID: serverID, Metrics: m, Findings: len(findings)}, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func main() { lambda.Start(handler) }
