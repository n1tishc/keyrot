package main

import (
	"fmt"
	"os/user"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/eventlog"
	"github.com/n1tishc/keyrot/internal/ftps"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/sshx"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

func newHostkeyCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hostkey",
		Short: "Inspect and (after out-of-band confirmation) accept vendor server host keys",
		Long: `A vendor's server host key is what proves we are talking to the vendor and not an interceptor.
keyrot pins host keys in known_hosts and refuses to connect on any mismatch (HOST_KEY_MISMATCH).

When a vendor legitimately changes its host key:
  1. keyrot hostkey show --host <name>         see what the server now presents (untrusted)
  2. confirm the new fingerprint with the vendor OUT OF BAND (phone / signed email / portal)
  3. keyrot hostkey accept --host <name> --fingerprint SHA256:... --ticket CHG-1234`,
	}
	cmd.AddCommand(newHostkeyShowCmd(g), newHostkeyAcceptCmd(g))
	return cmd
}

func newHostkeyShowCmd(g *globalOpts) *cobra.Command {
	var host string
	cmd := &cobra.Command{
		Use:   "show --host <endpoint>",
		Short: "Compare the host keys a server presents with the pinned ones (trusts nothing)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			e, err := inv.Endpoint(host)
			if err != nil {
				return err
			}
			if e.IsCert() {
				return showServerCert(cmd, inv, e)
			}
			pinned, err := sshx.PinnedHostKeys(inv.KnownHostsPath(), e.Addr())
			if err != nil {
				return err
			}
			presented, err := sshx.FetchHostKeys(cmd.Context(), e.Addr())
			if err != nil {
				return fmt.Errorf("fetch host keys from %s: %w", e.Addr(), err)
			}
			pinnedFP := map[string]bool{}
			for _, k := range pinned {
				pinnedFP[ssh.FingerprintSHA256(k)] = true
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s (%s)  vendor contact: %s\n\n", e.Name, e.Addr(), e.Contact)
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "SOURCE\tTYPE\tFINGERPRINT\tSTATUS")
			mismatch := false
			for _, k := range presented {
				status := "matches pin"
				if !pinnedFP[ssh.FingerprintSHA256(k)] {
					status = "NOT PINNED"
					if hasType(pinned, k.Type()) {
						status = "CHANGED (pin differs)"
						mismatch = true
					}
				}
				fmt.Fprintf(tw, "server\t%s\t%s\t%s\n", k.Type(), ssh.FingerprintSHA256(k), status)
			}
			for _, k := range pinned {
				status := "presented"
				if !slices.ContainsFunc(presented, func(p ssh.PublicKey) bool { return ssh.FingerprintSHA256(p) == ssh.FingerprintSHA256(k) }) {
					status = "NOT presented by server"
				}
				fmt.Fprintf(tw, "known_hosts\t%s\t%s\t%s\n", k.Type(), ssh.FingerprintSHA256(k), status)
			}
			_ = tw.Flush()
			if mismatch {
				fmt.Fprintf(w, "\nHost key changed. Do NOT accept until %s confirms the new fingerprint out of band.\n", e.Vendor)
				return &exitError{code: 3, err: fmt.Errorf("")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "endpoint name")
	_ = cmd.MarkFlagRequired("host")
	return cmd
}

func newHostkeyAcceptCmd(g *globalOpts) *cobra.Command {
	var host, fingerprint, ticket string
	cmd := &cobra.Command{
		Use:   "accept --host <endpoint> --fingerprint SHA256:...",
		Short: "Pin a new vendor host key after out-of-band confirmation (audited)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !strings.HasPrefix(fingerprint, "SHA256:") {
				return fmt.Errorf("--fingerprint must be a SHA256:... fingerprint obtained from the vendor out of band")
			}
			inv, err := g.loadInventory()
			if err != nil {
				return err
			}
			e, err := inv.Endpoint(host)
			if err != nil {
				return err
			}
			if e.IsCert() {
				return acceptServerCert(cmd, inv, e, fingerprint, ticket)
			}
			lg, err := openEventLog(inv)
			if err != nil {
				return err
			}
			defer lg.Close()
			operator := "unknown"
			if u, err := user.Current(); err == nil {
				operator = u.Username
			}
			details := map[string]string{"operator": operator, "ticket": ticket}

			presented, err := sshx.FetchHostKeys(cmd.Context(), e.Addr())
			if err != nil {
				return fmt.Errorf("fetch host keys from %s: %w", e.Addr(), err)
			}
			var match ssh.PublicKey
			var offered []string
			for _, k := range presented {
				offered = append(offered, k.Type()+" "+ssh.FingerprintSHA256(k))
				if sameFingerprint(ssh.FingerprintSHA256(k), fingerprint) {
					match = k
				}
			}
			if match == nil {
				details["presented"] = strings.Join(offered, "; ")
				_ = lg.Log(eventlog.Event{Host: e.Name, Action: "HOST_KEY_ACCEPT_REFUSED", NewFingerprint: fingerprint,
					Result: eventlog.ResultFailed, Error: "fingerprint not presented by server", Details: details})
				return fmt.Errorf("the server does not present %s (it presents: %s).\n"+
					"Refusing: either the vendor gave a different fingerprint or you are not talking to the vendor",
					fingerprint, strings.Join(offered, ", "))
			}

			// Pin ONLY the verified key; other key types the server offers were not confirmed.
			fingerprint = ssh.FingerprintSHA256(match) // canonical form for the audit log
			removed, backup, err := sshx.ReplacePinnedHostKeys(inv.KnownHostsPath(), e.Addr(), []ssh.PublicKey{match})
			if err != nil {
				return err
			}
			details["previous_pins"] = strings.Join(removed, ", ")
			details["known_hosts_backup"] = backup
			details["key_type"] = match.Type()
			_ = lg.Log(eventlog.Event{Host: e.Name, Action: "HOST_KEY_ACCEPTED", OldFingerprint: strings.Join(removed, ","),
				NewFingerprint: fingerprint, Result: eventlog.ResultOK, Details: details})

			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "Pinned %s %s for %s (%s)\n", match.Type(), fingerprint, e.Name, e.Addr())
			fmt.Fprintf(w, "  replaced %d previous pin(s); backup: %s\n", len(removed), sshx.DisplayPath(backup))
			fmt.Fprintf(w, "  audit: HOST_KEY_ACCEPTED by %s%s\n", operator, map[bool]string{true: " ticket " + ticket}[ticket != ""])
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "endpoint name")
	cmd.Flags().StringVar(&fingerprint, "fingerprint", "", "new host key fingerprint, as confirmed by the vendor out of band")
	cmd.Flags().StringVar(&ticket, "ticket", "", "change ticket / reference for the audit log")
	_ = cmd.MarkFlagRequired("host")
	_ = cmd.MarkFlagRequired("fingerprint")
	return cmd
}

// sameFingerprint compares SHA256 fingerprints, ignoring base64 padding (OpenSSH omits it,
// some vendor portals and APIs include it).
func sameFingerprint(a, b string) bool {
	return strings.TrimRight(a, "=") == strings.TrimRight(b, "=")
}

func hasType(keys []ssh.PublicKey, t string) bool {
	return slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return k.Type() == t })
}

// ---- TLS (FTPS) server certificates: the same workflow, pinning the certificate's key (SPKI).

func showServerCert(cmd *cobra.Command, inv *inventory.Inventory, e inventory.Endpoint) error {
	if e.Protocol != inventory.ProtocolFTPS {
		return fmt.Errorf("%s: AS2 partners are identified by the certificate that signs their MDNs (as2.mdn_cert), not a pin", e.Name)
	}
	pins, err := tlsx.LoadPins(inv.TLSPinsPath())
	if err != nil {
		return err
	}
	c, err := ftps.FetchServerCert(cmd.Context(), e.Addr(), e.Host)
	if err != nil {
		return fmt.Errorf("fetch server certificate from %s: %w", e.Addr(), err)
	}
	got := tlsx.SPKIFingerprint(c)
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "%s (%s)  vendor contact: %s\n\n", e.Name, e.Addr(), e.Contact)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tSUBJECT\tSPKI PIN\tEXPIRES\tSTATUS")
	status := "matches pin"
	if !slices.Contains(pins.For(e.Addr()), got) {
		status = "NOT PINNED"
		if len(pins.For(e.Addr())) > 0 {
			status = "CHANGED (pin differs)"
		}
	}
	fmt.Fprintf(tw, "server\t%s\t%s\t%s\t%s\n", c.Subject.CommonName, got, c.NotAfter.UTC().Format(time.DateOnly), status)
	for _, p := range pins.For(e.Addr()) {
		st := "presented"
		if p != got {
			st = "NOT presented by server"
		}
		fmt.Fprintf(tw, "tls_pins\t\t%s\t\t%s\n", p, st)
	}
	_ = tw.Flush()
	if status != "matches pin" {
		fmt.Fprintf(w, "\nServer certificate key not pinned. Do NOT accept until %s confirms the pin out of band.\n", e.Vendor)
		return &exitError{code: 3, err: fmt.Errorf("")}
	}
	return nil
}

func acceptServerCert(cmd *cobra.Command, inv *inventory.Inventory, e inventory.Endpoint, fingerprint, ticket string) error {
	if e.Protocol != inventory.ProtocolFTPS {
		return fmt.Errorf("%s: AS2 partners are identified by their MDN signing certificate (as2.mdn_cert), not a pin", e.Name)
	}
	lg, err := openEventLog(inv)
	if err != nil {
		return err
	}
	defer lg.Close()
	operator := "unknown"
	if u, err := user.Current(); err == nil {
		operator = u.Username
	}
	details := map[string]string{"operator": operator, "ticket": ticket, "pin_type": "tls-spki"}
	c, err := ftps.FetchServerCert(cmd.Context(), e.Addr(), e.Host)
	if err != nil {
		return fmt.Errorf("fetch server certificate from %s: %w", e.Addr(), err)
	}
	got := tlsx.SPKIFingerprint(c)
	if !sameFingerprint(got, fingerprint) {
		details["presented"] = got
		_ = lg.Log(eventlog.Event{Host: e.Name, Action: "HOST_KEY_ACCEPT_REFUSED", NewFingerprint: fingerprint,
			Result: eventlog.ResultFailed, Error: "pin not presented by server", Details: details})
		return fmt.Errorf("the server's certificate key is %s, not %s.\n"+
			"Refusing: either the vendor gave a different pin or you are not talking to the vendor", got, fingerprint)
	}
	pins, err := tlsx.LoadPins(inv.TLSPinsPath())
	if err != nil {
		return err
	}
	previous := pins.For(e.Addr())
	backup, err := tlsx.ReplacePins(inv.TLSPinsPath(), e.Addr(), []string{got})
	if err != nil {
		return err
	}
	details["previous_pins"] = strings.Join(previous, ", ")
	details["pins_backup"] = backup
	details["subject"] = c.Subject.CommonName
	_ = lg.Log(eventlog.Event{Host: e.Name, Action: "HOST_KEY_ACCEPTED", OldFingerprint: strings.Join(previous, ","),
		NewFingerprint: got, Result: eventlog.ResultOK, Details: details})
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "Pinned TLS certificate key %s (%q, expires %s) for %s (%s)\n", got, c.Subject.CommonName,
		c.NotAfter.UTC().Format(time.DateOnly), e.Name, e.Addr())
	fmt.Fprintf(w, "  replaced %d previous pin(s); backup: %s\n", len(previous), sshx.DisplayPath(backup))
	fmt.Fprintf(w, "  audit: HOST_KEY_ACCEPTED by %s%s\n", operator, map[bool]string{true: " ticket " + ticket}[ticket != ""])
	return nil
}
