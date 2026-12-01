package main

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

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

	root.AddCommand(newScanCmd(g))
	return root
}

func (g *globalOpts) loadInventory() (*inventory.Inventory, error) {
	return inventory.Load(g.inventoryPath)
}

// dialEndpoint connects to e using the client key currently referenced by <keys_dir>/<name>.current.
func (g *globalOpts) dialEndpoint(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint) (*sshx.Client, error) {
	signer, _, err := sshx.LoadSigner(inv.CurrentKeyPath(e))
	if err != nil {
		return nil, err
	}
	return g.dialWith(ctx, inv, e, signer)
}

func (g *globalOpts) dialWith(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint, signer ssh.Signer) (*sshx.Client, error) {
	if g.insecureLab {
		fmt.Fprintln(os.Stderr, "WARNING: --insecure-lab: server host key NOT verified for", e.Name)
	}
	return sshx.Dial(ctx, sshx.DialConfig{
		Addr:                  e.Addr(),
		User:                  e.Account,
		Signer:                signer,
		KnownHosts:            inv.KnownHostsPath(),
		InsecureIgnoreHostKey: g.insecureLab,
	})
}
