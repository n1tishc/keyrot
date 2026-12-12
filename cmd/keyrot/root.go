package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// globalOpts are flags shared by every subcommand.
type globalOpts struct {
	inventoryPath string
	insecureLab   bool
}

func newRootCmd() *cobra.Command {
	g := &globalOpts{}
	root := &cobra.Command{
		Use:   "keyrot",
		Short: "SSH key lifecycle automation for SFTP endpoints",
		Long: `keyrot inventories, audits and rotates the SSH client keys an enterprise file-transfer
platform uses to authenticate to external vendor SFTP endpoints.

Host keys are always verified against known_hosts; keyrot fails closed on any mismatch.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&g.inventoryPath, "inventory", "i", "inventory.yaml", "path to inventory file")
	root.PersistentFlags().BoolVar(&g.insecureLab, "insecure-lab", false,
		"DANGEROUS: skip server host key verification (lab debugging only)")

	root.AddCommand(newScanCmd(g), newAuditCmd(g), newRotateCmd(g), newTransferCmd(g), newHostkeyCmd(g), newReportCmd(g), newProgramCmd(g), newSimulateCmd(g), newTUICmd(g), newGatewayCmd(g), newCampaignCmd(g))
	return root
}

// loadInventory loads the inventory for the endpoint (outbound) commands. An inventory that
// only describes gateways is refused: otherwise `audit` would scan nothing and report clean -
// a silent pass for a CI/cron gate - while the gateway has violations.
func (g *globalOpts) loadInventory() (*inventory.Inventory, error) {
	inv, err := inventory.Load(g.inventoryPath)
	if err != nil {
		return nil, err
	}
	if err := requireEndpoints(inv); err != nil {
		return nil, err
	}
	return inv, nil
}

func requireEndpoints(inv *inventory.Inventory) error {
	if len(inv.Endpoints) == 0 {
		return fmt.Errorf("the inventory has no endpoints (outbound vendor accounts), only gateways; for partner accounts use: keyrot gateway scan | keyrot gateway audit")
	}
	return nil
}

// loadGatewayInventory loads the inventory for the gateway (inbound) commands.
func (g *globalOpts) loadGatewayInventory() (*inventory.Inventory, error) {
	return inventory.Load(g.inventoryPath)
}

func (g *globalOpts) dialWith(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint, signer ssh.Signer) (*sshx.Client, error) {
	if g.insecureLab {
		fmt.Fprintln(os.Stderr, "WARNING: --insecure-lab: server host key NOT verified for", e.Name)
	}
	c, err := sshx.Dial(ctx, sshx.DialConfig{
		Addr:                  e.Addr(),
		User:                  e.Account,
		Signer:                signer,
		KnownHosts:            inv.KnownHostsPath(),
		InsecureIgnoreHostKey: g.insecureLab,
	})
	var hk *sshx.HostKeyError
	if errors.As(err, &hk) {
		logHostKeyEvent(inv, e, hk)
	}
	return c, err
}

// logHostKeyEvent records a host key verification failure. These are security events: a
// mismatch is either an unannounced vendor change or an interception attempt.
func logHostKeyEvent(inv *inventory.Inventory, e inventory.Endpoint, hk *sshx.HostKeyError) {
	lg, err := openEventLog(inv)
	if err != nil {
		return
	}
	defer lg.Close()
	_ = lg.Log(eventlog.Event{
		Host: e.Name, Account: e.Account, Action: string(hk.Kind), Result: eventlog.ResultFailed,
		ErrorKind: string(hk.Kind), Error: hk.Error(),
		Details: map[string]string{
			"presented_fingerprint": hk.Presented,
			"presented_type":        hk.PresentedTy,
			"pinned_fingerprints":   strings.Join(hk.Expected, ","),
			"addr":                  hk.Addr,
		},
	})
}
