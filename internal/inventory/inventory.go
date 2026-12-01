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

	// baseDir is the directory containing the inventory file; relative paths resolve against it.
	baseDir string
}

// Settings holds client-side paths. Relative paths are resolved against the inventory file.
type Settings struct {
	KeysDir    string `yaml:"keys_dir"`    // client private keys + <endpoint>.current pointers
	KnownHosts string `yaml:"known_hosts"` // pinned server host keys
	StateDir   string `yaml:"state_dir"`   // SQLite DB, audit log, backups
}

// Endpoint is one vendor SFTP account that keyrot manages a key for.
type Endpoint struct {
	Name    string `yaml:"name"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
	Account string `yaml:"account"`
	Vendor  string `yaml:"vendor"`
	Contact string `yaml:"contact"`

	// Backend selects where this endpoint's authorized keys live:
	//   "authorized_keys" (default) - ~/.ssh/authorized_keys edited over SFTP
	//   "aws-transfer"              - AWS Transfer Family service-managed user (see AWSTransfer)
	Backend     string       `yaml:"backend"`
	AWSTransfer *AWSTransfer `yaml:"aws_transfer"`

	// RotationWindow restricts when keyrot may rotate this endpoint (empty = any time).
	RotationWindow Window `yaml:"rotation_window"`

	// ExtraAuthorizedKeys are keys that are legitimately present on the endpoint but not managed
	// by keyrot (e.g. the vendor's own monitoring key). Anything else that is not keyrot's current
	// key for this endpoint is reported as UNKNOWN_KEY.
	ExtraAuthorizedKeys []ExtraKey `yaml:"extra_authorized_keys"`
}

// Backend names.
const (
	BackendAuthorizedKeys = "authorized_keys"
	BackendAWSTransfer    = "aws-transfer"
)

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
}

// DefaultPolicy is applied for any policy field the inventory leaves empty.
var DefaultPolicy = Policy{
	AllowedKeyTypes:        []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"},
	MinRSABits:             3072,
	MaxKeyAgeDays:          90,
	RotationDueWarningDays: 14,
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
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Port == 0 {
			inv.Endpoints[i].Port = 22
		}
		if inv.Endpoints[i].Backend == "" {
			inv.Endpoints[i].Backend = BackendAuthorizedKeys
		}
	}
}

func (inv *Inventory) validate() error {
	if len(inv.Endpoints) == 0 {
		return errors.New("inventory has no endpoints")
	}
	seen := map[string]bool{}
	var errs []error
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
		default:
			errs = append(errs, fmt.Errorf("%s: unknown backend %q", where, e.Backend))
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

// StateDir returns the absolute state directory.
func (inv *Inventory) StateDir() string { return inv.Path(inv.Settings.StateDir) }

// CurrentKeyPath is the client-side pointer (symlink) to the private key currently used for e.
func (inv *Inventory) CurrentKeyPath(e Endpoint) string {
	return filepath.Join(inv.KeysDir(), e.Name+".current")
}
