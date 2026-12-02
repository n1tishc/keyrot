package main

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// transfer simulates the EDT platform's file-transfer job: every attempt re-reads
// <endpoint>.current (as a real job would at start-up), connects, and round-trips a file.
// Running it in a loop during `keyrot rotate` demonstrates that rotation causes zero failures.
func newTransferCmd(g *globalOpts) *cobra.Command {
	var host string
	var duration, interval time.Duration
	var count, size int
	cmd := &cobra.Command{
		Use:   "transfer --host <endpoint>",
		Short: "Simulate a file-transfer job against an endpoint (optionally in a loop)",
		Example: `  keyrot transfer --host vendor-a
  keyrot transfer --host vendor-a --duration 30s --interval 100ms   # run during a rotation`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			e, err := inv.Endpoint(host)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if duration > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, duration)
				defer cancel()
			}
			w := cmd.OutOrStdout()
			ok, failed := 0, 0
			keysUsed := map[string]int{}
			var order []string
			for i := 0; count == 0 || i < count; i++ {
				if ctx.Err() != nil {
					break
				}
				var fp string
				var err error
				var signer ssh.Signer
				if e.IsCert() {
					fp, err = certTransfer(ctx, inv, e)
				} else if signer, _, err = sshx.LoadSigner(inv.CurrentKeyPath(e)); err == nil {
					fp = ssh.FingerprintSHA256(signer.PublicKey())
					var c *sshx.Client
					c, err = g.dialWith(context.WithoutCancel(ctx), inv, e, signer)
					if err == nil {
						_, err = c.VerifyTransfer("job", size)
						c.Close()
					}
				}
				if err != nil {
					failed++
					fmt.Fprintf(w, "%s  attempt %d FAILED with key %s: %v\n", time.Now().Format("15:04:05.000"), i+1, fp, err)
				} else {
					ok++
					if keysUsed[fp] == 0 {
						order = append(order, fp)
						fmt.Fprintf(w, "%s  attempt %d ok, now using key %s\n", time.Now().Format("15:04:05.000"), i+1, fp)
					}
					keysUsed[fp]++
				}
				if duration == 0 && count == 0 {
					break // single shot
				}
				select {
				case <-ctx.Done():
				case <-time.After(interval):
				}
			}
			fmt.Fprintf(w, "transfers: %d ok, %d failed", ok, failed)
			for _, fp := range order {
				fmt.Fprintf(w, " | %s×%d", fp[:19], keysUsed[fp])
			}
			fmt.Fprintln(w)
			if failed > 0 {
				return &exitError{code: 1, err: fmt.Errorf("%d transfer(s) failed", failed)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "endpoint name from the inventory")
	cmd.Flags().DurationVar(&duration, "duration", 0, "keep transferring for this long")
	cmd.Flags().DurationVar(&interval, "interval", 200*time.Millisecond, "pause between transfers")
	cmd.Flags().IntVar(&count, "count", 0, "number of transfers (0 = one, or unlimited with --duration)")
	cmd.Flags().IntVar(&size, "size", 4096, "payload bytes per transfer")
	_ = cmd.MarkFlagRequired("host")
	return cmd
}

// certTransfer is one job attempt against an FTPS/AS2 endpoint: re-read <endpoint>.current,
// then move a file (FTPS round trip today; a signed AS2 message with a verified MDN once AS2 lands).
func certTransfer(ctx context.Context, inv *inventory.Inventory, e inventory.Endpoint) (string, error) {
	cred, err := certStore(inv, e).Current()
	if err != nil {
		return "", err
	}
	p, err := certProber(inv, e)
	if err != nil {
		return cred.Fingerprint(), err
	}
	_, err = p.VerifyTransfer(context.WithoutCancel(ctx), cred, "job")
	return cred.Fingerprint(), err
}
