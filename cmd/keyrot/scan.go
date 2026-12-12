package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/awstransfer"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/ssmkeys"
)

// scanResult is what scan learned about one endpoint.
type scanResult struct {
	Endpoint    string        `json:"endpoint"`
	Addr        string        `json:"addr"`
	Account     string        `json:"account"`
	Vendor      string        `json:"vendor,omitempty"`
	ScannedAt   time.Time     `json:"scanned_at"`
	HostKey     string        `json:"host_key_fingerprint,omitempty"`
	ClientKeyFP string        `json:"client_key_fingerprint,omitempty"`
	Keys        []scannedKey  `json:"keys"`
	Modes       []scannedMode `json:"modes,omitempty"`
	Error       string        `json:"error,omitempty"`
	ErrorKind   string        `json:"error_kind,omitempty"`
	Protocol    string        `json:"protocol"`
	// VendorManaged: the vendor's key list is not visible to us; Keys holds only our own key.
	VendorManaged bool `json:"vendor_managed,omitempty"`
	// ServerCertNotAfter is when the vendor's TLS server certificate expires (ftps).
	ServerCertNotAfter *time.Time `json:"server_cert_not_after,omitempty"`
}

type scannedKey struct {
	Line        int    `json:"line"`
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Comment     string `json:"comment"`
	InUse       bool   `json:"in_use"` // this is the key keyrot currently authenticates with
	ParseError  string `json:"parse_error,omitempty"`
	// Certificates only (Credential "x509"): validity period.
	Credential string     `json:"credential,omitempty"`
	NotBefore  *time.Time `json:"not_before,omitempty"`
	NotAfter   *time.Time `json:"not_after,omitempty"`
}

type scannedMode struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
}

func newScanCmd(g *globalOpts) *cobra.Command {
	var host string
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:   "scan (--host <endpoint> | --all)",
		Short: "List the authorized keys on endpoints and record them in the inventory DB",
		Example: `  keyrot scan --host vendor-a
  keyrot scan --all --json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (host == "") == !all {
				return fmt.Errorf("specify exactly one of --host or --all")
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			endpoints, err := selectEndpoints(inv, host, all)
			if err != nil {
				return err
			}
			store, err := openStore(inv)
			if err != nil {
				return err
			}
			defer store.Close()

			results := collect(cmd.Context(), g, inv, endpoints)
			if err := recordScans(cmd.Context(), store, results); err != nil {
				return err
			}

			w := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				if err := enc.Encode(results); err != nil {
					return err
				}
			} else {
				for i, r := range results {
					if i > 0 {
						fmt.Fprintln(w)
					}
					printScan(w, r)
				}
			}
			failed := 0
			for _, r := range results {
				if r.Error != "" {
					failed++
				}
			}
			if failed > 0 {
				return &exitError{code: 1, err: fmt.Errorf("%d of %d endpoint(s) could not be scanned", failed, len(results))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "endpoint name from the inventory (e.g. vendor-a)")
	cmd.Flags().BoolVar(&all, "all", false, "scan every endpoint in the inventory")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func selectEndpoints(inv *inventory.Inventory, host string, all bool) ([]inventory.Endpoint, error) {
	if all {
		return inv.Endpoints, nil
	}
	e, err := inv.Endpoint(host)
	if err != nil {
		return nil, err
	}
	return []inventory.Endpoint{e}, nil
}

func openStore(inv *inventory.Inventory) (*inventory.Store, error) {
	return inventory.OpenStore(filepath.Join(inv.StateDir(), "keyrot.db"))
}

// collect scans endpoints concurrently (bounded) and returns results in inventory order.
func collect(ctx context.Context, g *globalOpts, inv *inventory.Inventory, endpoints []inventory.Endpoint) []scanResult {
	results := make([]scanResult, len(endpoints))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, e := range endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = scanEndpoint(ctx, g, inv, e)
		}()
	}
	wg.Wait()
	return results
}

func scanEndpoint(ctx context.Context, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint) scanResult {
	res := scanResult{Endpoint: e.Name, Addr: e.Addr(), Account: e.Account, Vendor: e.Vendor,
		ScannedAt: time.Now().UTC(), Keys: []scannedKey{}, Protocol: e.Protocol}
	if e.IsCert() {
		return scanCertEndpoint(ctx, inv, e, res)
	}
	fail := func(err error) scanResult {
		res.Error = err.Error()
		res.ErrorKind = sshx.ErrorKind(err)
		return res
	}
	signer, _, err := sshx.LoadSigner(inv.CurrentKeyPath(e))
	if err != nil {
		return fail(err)
	}
	res.ClientKeyFP = ssh.FingerprintSHA256(signer.PublicKey())

	if e.IsAWSTransfer() {
		return scanTransferFamily(ctx, e, res)
	}
	if e.IsSSM() {
		return scanSSM(ctx, e, res)
	}
	if e.IsVendorManaged() {
		return scanVendor(ctx, g, inv, e, signer, res)
	}

	client, err := g.dialWith(ctx, inv, e, signer)
	if err != nil {
		return fail(err)
	}
	defer client.Close()
	res.HostKey = ssh.FingerprintSHA256(client.HostKey)

	keys, _, err := client.ReadAuthorizedKeys()
	if err != nil {
		return fail(err)
	}
	for _, k := range keys {
		sk := scannedKey{Line: k.Line, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment}
		if k.ParseErr != nil {
			sk.ParseError = k.ParseErr.Error()
		}
		sk.InUse = k.Valid() && k.Fingerprint == res.ClientKeyFP
		res.Keys = append(res.Keys, sk)
	}

	// Modes of the paths sshd StrictModes checks (informational; failures here are non-fatal).
	if _, paths, err := client.StrictModesPaths(); err == nil {
		s, _ := client.SFTP()
		for _, p := range paths {
			if st, err := s.Lstat(p); err == nil {
				res.Modes = append(res.Modes, scannedMode{Path: p, Mode: uint32(st.Mode().Perm())})
			}
		}
	}
	return res
}

// scanVendor: only the vendor can see the keys on our account there, so a scan proves what we
// can prove: our current key still logs in (one login: through the same egress as our jobs), and
// which key that is. It never lists the vendor's key store; there is nothing to list.
func scanVendor(ctx context.Context, g *globalOpts, inv *inventory.Inventory, e inventory.Endpoint, signer ssh.Signer, res scanResult) scanResult {
	res.VendorManaged = true
	sk := ourKey(inv, e, signer)
	client, err := g.dialWith(ctx, inv, e, signer)
	if err != nil {
		res.Error, res.ErrorKind = err.Error(), sshx.ErrorKind(err)
		return res
	}
	defer client.Close()
	res.HostKey = ssh.FingerprintSHA256(client.HostKey)
	res.Keys = append(res.Keys, sk)
	return res
}

// ourKey describes the client key an endpoint uses now, from our own key store (its .pub file
// carries the comment, and so the created= date).
func ourKey(inv *inventory.Inventory, e inventory.Endpoint, signer ssh.Signer) scannedKey {
	pub := signer.PublicKey()
	sk := scannedKey{Line: 1, Fingerprint: ssh.FingerprintSHA256(pub), Type: pub.Type(), InUse: true}
	sk.Bits = sshx.KeyBits(pub)
	if _, path, err := sshx.LoadSigner(inv.CurrentKeyPath(e)); err == nil {
		if b, err := os.ReadFile(path + ".pub"); err == nil {
			if _, c, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
				sk.Comment = c
			}
		}
	}
	return sk
}

// scanTransferFamily lists a Transfer Family user's keys through the API (there is no
// authorized_keys file to read).
func scanTransferFamily(ctx context.Context, e inventory.Endpoint, res scanResult) scanResult {
	api, err := awstransfer.NewAPI(ctx, e.AWSTransfer.Region)
	if err == nil {
		var keys []awstransfer.Key
		keys, err = awstransfer.ListKeys(ctx, api, e.AWSTransfer.ServerID, e.Account)
		for i, k := range keys {
			sk := scannedKey{Line: i + 1, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment}
			if k.Pub == nil {
				sk.ParseError = "unparseable key body " + k.ID
			}
			sk.InUse = k.Pub != nil && k.Fingerprint == res.ClientKeyFP
			res.Keys = append(res.Keys, sk)
		}
	}
	if err != nil {
		res.Error, res.ErrorKind = err.Error(), sshx.ErrorKind(err)
	}
	return res
}

// scanSSM reads authorized_keys and the StrictModes paths through Systems Manager Run Command
// (the node's SSH host key is not involved, so it is not reported here; rotation verifies it).
func scanSSM(ctx context.Context, e inventory.Endpoint, res scanResult) scanResult {
	api, err := ssmkeys.NewAPI(ctx, e.SSM.Region)
	if err == nil {
		var content []byte
		var modes []ssmkeys.PathMode
		content, modes, err = ssmkeys.ReadAuthorizedKeys(ctx, api, e.SSM.InstanceID, e.Account)
		for _, k := range sshx.ParseAuthorizedKeys(content) {
			sk := scannedKey{Line: k.Line, Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment}
			if k.ParseErr != nil {
				sk.ParseError = k.ParseErr.Error()
			}
			sk.InUse = k.Valid() && k.Fingerprint == res.ClientKeyFP
			res.Keys = append(res.Keys, sk)
		}
		for _, m := range modes {
			res.Modes = append(res.Modes, scannedMode{Path: m.Path, Mode: m.Mode})
		}
	}
	if err != nil {
		res.Error, res.ErrorKind = err.Error(), sshx.ErrorKind(err)
	}
	return res
}

func recordScans(ctx context.Context, store *inventory.Store, results []scanResult) error {
	for _, r := range results {
		var obs []inventory.ObservedKey
		for _, k := range r.Keys {
			if k.ParseError != "" {
				continue
			}
			obs = append(obs, inventory.ObservedKey{Fingerprint: k.Fingerprint, Type: k.Type, Bits: k.Bits, Comment: k.Comment})
		}
		var scanErr error
		if r.Error != "" {
			scanErr = fmt.Errorf("%s", r.Error)
		}
		if err := store.RecordScan(ctx, r.Endpoint, r.Account, r.ScannedAt, obs, scanErr); err != nil {
			return fmt.Errorf("record scan for %s: %w", r.Endpoint, err)
		}
	}
	return nil
}

func printScan(w io.Writer, r scanResult) {
	fmt.Fprintf(w, "%s  %s@%s", r.Endpoint, r.Account, r.Addr)
	if r.Protocol != "" && r.Protocol != inventory.ProtocolSFTP {
		fmt.Fprintf(w, " [%s]", r.Protocol)
	}
	if r.Vendor != "" {
		fmt.Fprintf(w, "  (%s)", r.Vendor)
	}
	fmt.Fprintln(w)
	if r.HostKey != "" {
		fmt.Fprintf(w, "  host key (verified): %s", r.HostKey)
		if r.ServerCertNotAfter != nil {
			fmt.Fprintf(w, ", server certificate expires %s", r.ServerCertNotAfter.Format(time.DateOnly))
		}
		fmt.Fprintln(w)
	}
	if r.Error != "" {
		fmt.Fprintf(w, "  ERROR: %s\n", r.Error)
		return
	}
	if r.Protocol == inventory.ProtocolFTPS || r.Protocol == inventory.ProtocolAS2 {
		fmt.Fprintf(w, "  %d trusted certificate(s) in the partner's trust list   (* = certificate keyrot currently uses)\n\n", len(r.Keys))
	} else {
		if r.VendorManaged {
			fmt.Fprintf(w, "  our key, which still logs in (vendor-managed: only the vendor can list the keys on this account)\n\n")
		} else {
			fmt.Fprintf(w, "  %d authorized key(s)   (* = key keyrot currently authenticates with)\n\n", len(r.Keys))
		}
	}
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
