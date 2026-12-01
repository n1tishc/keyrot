package main

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// scanResult is what scan learned about one endpoint.
type scanResult struct {
	Endpoint    string       `json:"endpoint"`
	Addr        string       `json:"addr"`
	Account     string       `json:"account"`
	HostKey     string       `json:"host_key_fingerprint,omitempty"`
	ClientKeyFP string       `json:"client_key_fingerprint,omitempty"`
	Keys        []scannedKey `json:"keys"`
	Error       string       `json:"error,omitempty"`
}

type scannedKey struct {
	Line        int    `json:"line"`
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Comment     string `json:"comment"`
	InUse       bool   `json:"in_use"` // this is the key keyrot currently authenticates with
	ParseError  string `json:"parse_error,omitempty"`
}

func newScanCmd(g *globalOpts) *cobra.Command {
	var host string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "scan --host <endpoint>",
		Short: "List the authorized keys on an endpoint (fingerprint, type, bits, comment)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if host == "" {
				return fmt.Errorf("--host is required")
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			e, err := inv.Endpoint(host)
			if err != nil {
				return err
			}
			res := scanEndpoint(cmd, g, inv, e)
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			} else {
				printScan(cmd.OutOrStdout(), res)
			}
			if res.Error != "" {
				return &exitError{code: 1, err: fmt.Errorf("%s: %s", res.Endpoint, res.Error)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "endpoint name from the inventory (e.g. vendor-a)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func scanEndpoint(cmd *cobra.Command, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint) scanResult {
	res := scanResult{Endpoint: e.Name, Addr: e.Addr(), Account: e.Account, Keys: []scannedKey{}}
	signer, _, err := sshx.LoadSigner(inv.CurrentKeyPath(e))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.ClientKeyFP = ssh.FingerprintSHA256(signer.PublicKey())

	client, err := g.dialWith(cmd.Context(), inv, e, signer)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer client.Close()
	res.HostKey = ssh.FingerprintSHA256(client.HostKey)

	keys, _, err := client.ReadAuthorizedKeys()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	for _, k := range keys {
		sk := scannedKey{Line: k.Line, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment}
		if k.ParseErr != nil {
			sk.ParseError = k.ParseErr.Error()
		}
		sk.InUse = k.Valid() && k.Fingerprint == res.ClientKeyFP
		res.Keys = append(res.Keys, sk)
	}
	return res
}

func printScan(w io.Writer, r scanResult) {
	fmt.Fprintf(w, "%s  %s@%s\n", r.Endpoint, r.Account, r.Addr)
	if r.HostKey != "" {
		fmt.Fprintf(w, "  host key (verified): %s\n", r.HostKey)
	}
	if r.Error != "" {
		fmt.Fprintf(w, "  ERROR: %s\n", r.Error)
		return
	}
	fmt.Fprintf(w, "  %d authorized key(s)   (* = key keyrot currently authenticates with)\n\n", len(r.Keys))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  \tLINE\tTYPE\tBITS\tFINGERPRINT\tCOMMENT")
	for _, k := range r.Keys {
		mark := " "
		if k.InUse {
			mark = "*"
		}
		if k.ParseError != "" {
			fmt.Fprintf(tw, "  %s\t%d\t?\t?\t(unparseable)\t%s\n", mark, k.Line, k.ParseError)
			continue
		}
		fmt.Fprintf(tw, "  %s\t%d\t%s\t%d\t%s\t%s\n", mark, k.Line, k.Type, k.Bits, k.Fingerprint, k.Comment)
	}
	_ = tw.Flush()
}
