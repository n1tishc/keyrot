// Package inventory loads the declarative description of every managed SFTP endpoint
// (host, port, service account, owning vendor, contact) from inventory.yaml.
package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"
)

// Inventory is the parsed inventory.yaml.
type Inventory struct {
	Settings  Settings   `yaml:"settings"`
	Policy    Policy     `yaml:"policy"`
	Endpoints []Endpoint `yaml:"endpoints"`
	// Gateways are MFT servers we operate that partners log in to (inbound). See gateway.go.
	Gateways []Gateway `yaml:"gateways"`

	// baseDir is the directory containing the inventory file; relative paths resolve against it.
	baseDir string
}

// Settings holds client-side paths. Relative paths are resolved against the inventory file.
type Settings struct {
	KeysDir    string `yaml:"keys_dir"`    // client private keys + <endpoint>.current pointers
	KnownHosts string `yaml:"known_hosts"` // pinned server host keys
	TLSPins    string `yaml:"tls_pins"`    // pinned server certificate keys (FTPS, AS2)
	StateDir   string `yaml:"state_dir"`   // SQLite DB, audit log, backups
	// SimClock is the world's scaled clock (world/.sim/clock.json). When set, "now" is sim time
	// and every real timestamp from a gateway (its log, last_login) is converted to sim time
	// through it. Empty: real time.
	SimClock string `yaml:"sim_clock"`
}

// Endpoint is one vendor account that keyrot manages a client credential for.
type Endpoint struct {
	Name string `yaml:"name"`
	// Protocol is how files move and therefore what the credential is:
	//   "sftp" (default) - SSH client key in the vendor's authorized keys
	//   "ftps"           - X.509 client certificate (mutual TLS) in the vendor's trust list
	//   "as2"            - X.509 signing certificate in the trading partner's partnership
	//                      (reserved: designed, not implemented yet - see the README roadmap)
	Protocol string `yaml:"protocol"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Account  string `yaml:"account"`
	Vendor   string `yaml:"vendor"`
	Contact  string `yaml:"contact"`

	// Backend selects where this endpoint's authorized keys live:
	//   "authorized_keys" (default) - ~/.ssh/authorized_keys edited over SFTP
	//   "aws-transfer"              - AWS Transfer Family service-managed user (see AWSTransfer)
	//   "ssm"                       - authorized_keys on a server we operate, edited through AWS
	//                                 Systems Manager Run Command (see SSM)
	Backend string `yaml:"backend"`
	// VendorManaged: backend "vendor". The vendor's own admins hold the key store on their server;
	// we can only ask them, by ticket, to add or remove our key.
	VendorManaged *VendorManaged `yaml:"vendor_managed"`
	AWSTransfer   *AWSTransfer   `yaml:"aws_transfer"`
	SSM           *SSMNode       `yaml:"ssm"`

	// PasswordFile holds the FTPS login password (FTPS sends USER/PASS inside TLS as well as
	// the client certificate). The file must be 0600.
	PasswordFile string `yaml:"password_file"`
	// TrustExchange is the command (argv) that reads/replaces the partner's trust list for our
	// certificate: "<cmd> get" prints a PEM bundle, "<cmd> put FILE" replaces it (ftps, as2).
	TrustExchange []string `yaml:"trust_exchange"`
	// AS2 holds AS2 identities and the partner URL (protocol as2).
	AS2 *AS2 `yaml:"as2"`

	// RotationWindow restricts when keyrot may rotate this endpoint (empty = any time).
	RotationWindow Window `yaml:"rotation_window"`
	// NoticeDays overrides policy.vendor_notice_days for this vendor (e.g. banks: 14).
	NoticeDays int `yaml:"notice_days"`

	// ExtraAuthorizedKeys are keys that are legitimately present on the endpoint but not managed
	// by keyrot (e.g. the vendor's own monitoring key). Anything else that is not keyrot's current
	// key for this endpoint is reported as UNKNOWN_KEY.
	ExtraAuthorizedKeys []ExtraKey `yaml:"extra_authorized_keys"`
}

// Protocol names.
const (
	ProtocolSFTP = "sftp"
	ProtocolFTPS = "ftps"
	ProtocolAS2  = "as2"
)

// IsCert reports whether the endpoint's credential is an X.509 certificate (not an SSH key).
func (e Endpoint) IsCert() bool { return e.Protocol == ProtocolFTPS || e.Protocol == ProtocolAS2 }

// AS2 describes one AS2 trading partnership. Messages are POSTed to URL; host/port of the
// endpoint are what the TLS pin is checked against when URL is https.
type AS2 struct {
	URL     string `yaml:"url"`      // partner's AS2 receive URL
	From    string `yaml:"as2_from"` // our AS2-From identifier
	To      string `yaml:"as2_to"`   // partner's AS2-To identifier
	MDNCert string `yaml:"mdn_cert"` // partner's certificate (PEM) that signs MDNs
}

// Backend names.
const (
	BackendAuthorizedKeys = "authorized_keys"
	BackendAWSTransfer    = "aws-transfer"
	BackendSSM            = "ssm"
	BackendVendor         = "vendor" // keys changed only by the vendor, on our request (keyrot campaign)
)

// VendorManaged configures an endpoint whose key store only the vendor can change.
type VendorManaged struct {
	DeskURL     string `yaml:"desk_url"`     // where we raise key-change tickets with the vendor
	TransferLog string `yaml:"transfer_log"` // our MFT's outbound transfer log (JSON lines, internal/outlog)
	// FailureBudget is how many failed logins (our verification logins plus our own jobs') keyrot
	// tolerates against this vendor within FailureWindowDays before it stops probing. The vendor's
	// brute-force threshold is not ours to see, so this is set conservatively below it.
	FailureBudget     int              `yaml:"failure_budget"`
	FailureWindowDays int              `yaml:"failure_window_days"`
	Campaign          CampaignSettings `yaml:"campaign"`
}

// IsVendorManaged reports whether only the vendor can change the endpoint's key store.
func (e Endpoint) IsVendorManaged() bool { return e.Backend == BackendVendor }

// SSMNode locates a managed node (EC2 "i-…" or hybrid "mi-…") for the ssm backend.
type SSMNode struct {
	Region     string `yaml:"region"`
	InstanceID string `yaml:"instance_id"`
}

// IsSSM reports whether the endpoint uses the Systems Manager backend.
func (e Endpoint) IsSSM() bool { return e.Backend == BackendSSM }

// AWSTransfer locates a Transfer Family user. The SFTP host/port/account fields of the endpoint
// still describe how to connect for verification (host = server endpoint, port 22,
// account = Transfer user name).
type AWSTransfer struct {
	Region   string `yaml:"region"`
	ServerID string `yaml:"server_id"`
}

// IsAWSTransfer reports whether the endpoint uses the Transfer Family backend.
func (e Endpoint) IsAWSTransfer() bool { return e.Backend == BackendAWSTransfer }

// ExtraKey documents an approved, non-managed key on an endpoint.
type ExtraKey struct {
	Fingerprint string `yaml:"fingerprint"` // SHA256:...
	Owner       string `yaml:"owner"`
	Reason      string `yaml:"reason"`
}

// Policy is the key policy every endpoint is audited against.
type Policy struct {
	AllowedKeyTypes        []string `yaml:"allowed_key_types"`         // ssh wire types
	MinRSABits             int      `yaml:"min_rsa_bits"`              // e.g. 3072
	MaxKeyAgeDays          int      `yaml:"max_key_age_days"`          // rotate at least this often
	RotationDueWarningDays int      `yaml:"rotation_due_warning_days"` // "due soon" horizon
	CertValidityDays       int      `yaml:"cert_validity_days"`        // lifetime of certificates keyrot issues
	CertExpiryWarningDays  int      `yaml:"cert_expiry_warning_days"`  // CERT_EXPIRING horizon (ours and the vendor's)
	VendorNoticeDays       int      `yaml:"vendor_notice_days"`        // how far ahead vendors are told about a rotation
}

// DefaultPolicy is applied for any policy field the inventory leaves empty.
var DefaultPolicy = Policy{
	AllowedKeyTypes:        []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"},
	MinRSABits:             3072,
	MaxKeyAgeDays:          90,
	RotationDueWarningDays: 14,
	CertValidityDays:       365,
	CertExpiryWarningDays:  30,
	VendorNoticeDays:       7,
}

// Addr returns host:port suitable for net.Dial and known_hosts lookups.
func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

// Load reads and validates an inventory file.
func Load(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}
	inv, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	inv.baseDir = abs
	return inv, nil
}

// Parse decodes and validates inventory YAML. Unknown fields are rejected so typos fail loudly.
func Parse(data []byte) (*Inventory, error) {
	var inv Inventory
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	inv.applyDefaults()
	if err := inv.validate(); err != nil {
		return nil, err
	}
	return &inv, nil
}

func (inv *Inventory) applyDefaults() {
	if inv.Settings.KeysDir == "" {
		inv.Settings.KeysDir = "lab/.keys"
	}
	if inv.Settings.KnownHosts == "" {
		inv.Settings.KnownHosts = filepath.Join(inv.Settings.KeysDir, "known_hosts")
	}
	if inv.Settings.TLSPins == "" {
		inv.Settings.TLSPins = filepath.Join(inv.Settings.KeysDir, "tls_pins")
	}
	if inv.Settings.StateDir == "" {
		inv.Settings.StateDir = ".keyrot"
	}
	if len(inv.Policy.AllowedKeyTypes) == 0 {
		inv.Policy.AllowedKeyTypes = DefaultPolicy.AllowedKeyTypes
	}
	if inv.Policy.MinRSABits == 0 {
		inv.Policy.MinRSABits = DefaultPolicy.MinRSABits
	}
	if inv.Policy.MaxKeyAgeDays == 0 {
		inv.Policy.MaxKeyAgeDays = DefaultPolicy.MaxKeyAgeDays
	}
	if inv.Policy.RotationDueWarningDays == 0 {
		inv.Policy.RotationDueWarningDays = DefaultPolicy.RotationDueWarningDays
	}
	if inv.Policy.CertValidityDays == 0 {
		inv.Policy.CertValidityDays = DefaultPolicy.CertValidityDays
	}
	if inv.Policy.VendorNoticeDays == 0 {
		inv.Policy.VendorNoticeDays = DefaultPolicy.VendorNoticeDays
	}
	if inv.Policy.CertExpiryWarningDays == 0 {
		inv.Policy.CertExpiryWarningDays = DefaultPolicy.CertExpiryWarningDays
	}
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Protocol == "" {
			inv.Endpoints[i].Protocol = ProtocolSFTP
		}
		if inv.Endpoints[i].Port == 0 {
			inv.Endpoints[i].Port = map[string]int{ProtocolFTPS: 21, ProtocolAS2: 443}[inv.Endpoints[i].Protocol]
			if inv.Endpoints[i].Port == 0 {
				inv.Endpoints[i].Port = 22
			}
		}
		if inv.Endpoints[i].Backend == "" {
			inv.Endpoints[i].Backend = BackendAuthorizedKeys
		}
		if vm := inv.Endpoints[i].VendorManaged; vm != nil {
			if vm.FailureBudget == 0 {
				vm.FailureBudget = 2
			}
			if vm.FailureWindowDays == 0 {
				vm.FailureWindowDays = 5
			}
			vm.Campaign.applyDefaults()
		}
	}
	for i := range inv.Gateways {
		inv.Gateways[i].applyDefaults()
	}
}

func (inv *Inventory) validate() error {
	if len(inv.Endpoints) == 0 && len(inv.Gateways) == 0 {
		return errors.New("inventory has no endpoints and no gateways")
	}
	seen := map[string]bool{}
	errs := []error{inv.validateGateways()}
	for i, e := range inv.Endpoints {
		where := fmt.Sprintf("endpoints[%d]", i)
		if e.Name == "" {
			errs = append(errs, fmt.Errorf("%s: name is required", where))
		} else {
			where = fmt.Sprintf("endpoint %q", e.Name)
		}
		if seen[e.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name", where))
		}
		seen[e.Name] = true
		if e.Host == "" {
			errs = append(errs, fmt.Errorf("%s: host is required", where))
		}
		if e.Account == "" {
			errs = append(errs, fmt.Errorf("%s: account is required", where))
		}
		if e.Port < 1 || e.Port > 65535 {
			errs = append(errs, fmt.Errorf("%s: port %d out of range", where, e.Port))
		}
		switch e.Backend {
		case BackendAuthorizedKeys:
		case BackendAWSTransfer:
			if e.AWSTransfer == nil || e.AWSTransfer.Region == "" || e.AWSTransfer.ServerID == "" {
				errs = append(errs, fmt.Errorf("%s: backend aws-transfer needs aws_transfer.region and aws_transfer.server_id", where))
			}
		case BackendSSM:
			if e.SSM == nil || e.SSM.Region == "" || e.SSM.InstanceID == "" {
				errs = append(errs, fmt.Errorf("%s: backend ssm needs ssm.region and ssm.instance_id", where))
			}
		case BackendVendor:
			if vm := e.VendorManaged; vm == nil || vm.DeskURL == "" || vm.TransferLog == "" {
				errs = append(errs, fmt.Errorf("%s: backend vendor needs vendor_managed.desk_url and vendor_managed.transfer_log", where))
			} else if err := vm.Campaign.validate(); err != nil {
				errs = append(errs, fmt.Errorf("%s: vendor_managed.campaign: %w", where, err))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: unknown backend %q", where, e.Backend))
		}
		switch e.Protocol {
		case ProtocolSFTP:
		case ProtocolFTPS:
			if e.PasswordFile == "" {
				errs = append(errs, fmt.Errorf("%s: protocol ftps needs password_file", where))
			}
		case ProtocolAS2:
			if e.AS2 == nil || e.AS2.URL == "" || e.AS2.From == "" || e.AS2.To == "" || e.AS2.MDNCert == "" {
				errs = append(errs, fmt.Errorf("%s: protocol as2 needs as2.url, as2.as2_from, as2.as2_to and as2.mdn_cert", where))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: unknown protocol %q (sftp, ftps, as2)", where, e.Protocol))
		}
		if e.IsCert() && len(e.TrustExchange) == 0 {
			errs = append(errs, fmt.Errorf("%s: protocol %s needs trust_exchange (command that reads/replaces the partner's trust list)", where, e.Protocol))
		}
		if e.IsCert() && e.Backend != BackendAuthorizedKeys {
			errs = append(errs, fmt.Errorf("%s: backend %q only applies to sftp endpoints", where, e.Backend))
		}
		if err := e.RotationWindow.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	return errors.Join(errs...)
}

// Endpoint looks up an endpoint by name.
func (inv *Inventory) Endpoint(name string) (Endpoint, error) {
	for _, e := range inv.Endpoints {
		if e.Name == name {
			return e, nil
		}
	}
	return Endpoint{}, fmt.Errorf("endpoint %q not found in inventory", name)
}

// Path resolves a (possibly relative) settings path against the inventory file's directory.
func (inv *Inventory) Path(p string) string {
	if filepath.IsAbs(p) || inv.baseDir == "" {
		return p
	}
	return filepath.Join(inv.baseDir, p)
}

// KeysDir returns the absolute client key directory.
func (inv *Inventory) KeysDir() string { return inv.Path(inv.Settings.KeysDir) }

// KnownHostsPath returns the absolute known_hosts path.
func (inv *Inventory) KnownHostsPath() string { return inv.Path(inv.Settings.KnownHosts) }

// TLSPinsPath returns the absolute TLS pin file path.
func (inv *Inventory) TLSPinsPath() string { return inv.Path(inv.Settings.TLSPins) }

// StateDir returns the absolute state directory.
func (inv *Inventory) StateDir() string { return inv.Path(inv.Settings.StateDir) }

// CurrentKeyPath is the client-side pointer (symlink) to the private key currently used for e.
func (inv *Inventory) CurrentKeyPath(e Endpoint) string {
	return filepath.Join(inv.KeysDir(), e.Name+".current")
}
