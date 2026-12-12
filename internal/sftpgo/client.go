// Package sftpgo is keyrot's client for the admin REST API of an SFTPGo gateway: the MFT server
// we operate that trading partners log in to (it stands in for an Axway SecureTransport).
//
// Partners own their private keys. The gateway stores only their public keys, as a list on the
// user record (SecureTransport calls these "login certificates"). keyrot reads and edits that
// list through the API; it never has a shell on the gateway.
//
// The API trap this client exists to avoid: PUT /api/v2/users/{name} REPLACES the whole user.
// A payload that omits public_keys deletes every key; one that omits status disables the
// account. So every edit here is read-modify-write on the raw JSON (fields keyrot does not know
// about travel back untouched), followed by a re-read that proves the result.
package sftpgo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/sshx"
)

// Client talks to one gateway's admin API with an admin-scoped API key.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:8400
	APIKey  string
	HTTP    *http.Client
}

// New returns a client. The API key is sent as X-SFTPGO-API-KEY.
func New(baseURL, apiKey string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

// LoadAPIKey reads an API key file, refusing one that other users can read.
func LoadAPIKey(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("gateway API key: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("gateway API key %s is mode %#o; must be 0600", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", fmt.Errorf("gateway API key %s is empty", path)
	}
	return k, nil
}

// APIError is a non-2xx answer from the gateway.
type APIError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("sftpgo %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Message)
}

// ErrNotFound is returned (wrapped) for HTTP 404.
var ErrNotFound = errors.New("not found")

func (e *APIError) Unwrap() error {
	if e.Status == http.StatusNotFound {
		return ErrNotFound
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+"/api/v2"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-SFTPGO-API-KEY", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("sftpgo %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(data))
		var e struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && (e.Message != "" || e.Error != "") {
			msg = strings.TrimSpace(e.Message + " " + e.Error)
		}
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Message: msg}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("sftpgo %s %s: decode: %w", method, path, err)
		}
	}
	return nil
}

// User is the part of an SFTPGo user record keyrot reasons about. Raw keeps the complete
// record as the API returned it, for read-modify-write.
type User struct {
	Username           string
	Status             int // 1 active, 0 disabled
	PublicKeys         []string
	DeniedLoginMethods []string
	AllowedIP          []string
	Description        string
	AdditionalInfo     string
	CreatedAt          time.Time
	LastLogin          time.Time // zero if never

	Raw map[string]any
}

// Key is one public key on a user, parsed.
type Key struct {
	Index int    // 1-based position in public_keys
	Line  string // as stored
	Pub   ssh.PublicKey
	sshx.KeyInfo
	ParseError string
}

// Keys parses the user's public keys. Unparseable entries are returned with ParseError set.
func (u User) Keys() []Key {
	out := make([]Key, 0, len(u.PublicKeys))
	for i, line := range u.PublicKeys {
		k := Key{Index: i + 1, Line: line}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
		if err != nil {
			k.ParseError = err.Error()
		} else {
			k.Pub, k.KeyInfo = pub, sshx.Describe(pub, comment)
		}
		out = append(out, k)
	}
	return out
}

// PasswordLoginAllowed reports whether the account may log in with a password over SSH, which
// partner accounts must not (key-only, like SecureTransport's "certificate required").
func (u User) PasswordLoginAllowed() bool {
	return !slices.Contains(u.DeniedLoginMethods, "password")
}

func parseUser(raw map[string]any) (User, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return User{}, err
	}
	var t struct {
		Username       string   `json:"username"`
		Status         int      `json:"status"`
		PublicKeys     []string `json:"public_keys"`
		Description    string   `json:"description"`
		AdditionalInfo string   `json:"additional_info"`
		CreatedAt      int64    `json:"created_at"`
		LastLogin      int64    `json:"last_login"`
		Filters        struct {
			DeniedLoginMethods []string `json:"denied_login_methods"`
			AllowedIP          []string `json:"allowed_ip"`
		} `json:"filters"`
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return User{}, err
	}
	u := User{Username: t.Username, Status: t.Status, PublicKeys: t.PublicKeys, Description: t.Description,
		AdditionalInfo: t.AdditionalInfo, DeniedLoginMethods: t.Filters.DeniedLoginMethods,
		AllowedIP: t.Filters.AllowedIP, Raw: raw}
	if t.CreatedAt > 0 {
		u.CreatedAt = time.UnixMilli(t.CreatedAt).UTC()
	}
	if t.LastLogin > 0 {
		u.LastLogin = time.UnixMilli(t.LastLogin).UTC()
	}
	return u, nil
}

// GetUser fetches one user.
func (c *Client) GetUser(ctx context.Context, name string) (User, error) {
	var raw map[string]any
	if err := c.do(ctx, http.MethodGet, "/users/"+url.PathEscape(name), nil, &raw); err != nil {
		return User{}, err
	}
	return parseUser(raw)
}

// ListUsers returns every user on the gateway.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	const page = 100
	var out []User
	for offset := 0; ; offset += page {
		var raws []map[string]any
		path := fmt.Sprintf("/users?limit=%d&offset=%d&order=ASC", page, offset)
		if err := c.do(ctx, http.MethodGet, path, nil, &raws); err != nil {
			return nil, err
		}
		for _, r := range raws {
			u, err := parseUser(r)
			if err != nil {
				return nil, err
			}
			out = append(out, u)
		}
		if len(raws) < page {
			return out, nil
		}
	}
}

// KeyRecord is what keyrot knows about a key that the gateway does not store itself: when it
// was registered and under which change/ticket. Kept in the user's additional_info (an
// admin-only field), so the gateway stays the system of record.
type KeyRecord struct {
	Added time.Time `json:"added"`
	Ref   string    `json:"ref,omitempty"`
}

type additionalInfo struct {
	Keyrot struct {
		Keys map[string]KeyRecord `json:"keys"`
	} `json:"keyrot"`
}

// Registry returns keyrot's key records from additional_info (fingerprint -> record). ok is
// false if additional_info holds something other than keyrot's JSON (an admin's free text),
// in which case keyrot leaves it alone.
func (u User) Registry() (map[string]KeyRecord, bool) {
	if strings.TrimSpace(u.AdditionalInfo) == "" {
		return map[string]KeyRecord{}, true
	}
	var ai additionalInfo
	if err := json.Unmarshal([]byte(u.AdditionalInfo), &ai); err != nil {
		return nil, false
	}
	if ai.Keyrot.Keys == nil {
		ai.Keyrot.Keys = map[string]KeyRecord{}
	}
	return ai.Keyrot.Keys, true
}

// modify applies change to a fresh copy of the user, PUTs the complete record back and
// re-reads it. verify decides whether the re-read record is what we meant to write. change
// reports false when there is nothing to do; then nothing is written.
func (c *Client) modify(ctx context.Context, name string, change func(u User, raw map[string]any) (bool, error), verify func(before, after User) error) error {
	before, err := c.GetUser(ctx, name)
	if err != nil {
		return err
	}
	raw := before.Raw
	changed, err := change(before, raw)
	if err != nil || !changed {
		return err
	}
	// Belt and braces for the replace-whole-user trap: these must survive.
	raw["status"] = before.Status
	if err := c.do(ctx, http.MethodPut, "/users/"+url.PathEscape(name), raw, nil); err != nil {
		return err
	}
	after, err := c.GetUser(ctx, name)
	if err != nil {
		return fmt.Errorf("re-read %s after update: %w", name, err)
	}
	if after.Status != before.Status {
		return fmt.Errorf("re-read %s: status changed %d -> %d", name, before.Status, after.Status)
	}
	return verify(before, after)
}

func fingerprints(u User) []string {
	var fps []string
	for _, k := range u.Keys() {
		if k.ParseError == "" {
			fps = append(fps, k.Fingerprint)
		}
	}
	return fps
}

// AddKey authorizes one more public key (authorized_keys format) on the user, keeping every
// existing key, and records rec for it in additional_info when that field is keyrot's. Adding a
// key that is already there is a no-op.
func (c *Client) AddKey(ctx context.Context, name, line string, rec KeyRecord) error {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return fmt.Errorf("add key: not a valid public key: %w", err)
	}
	fp := ssh.FingerprintSHA256(pub)
	return c.modify(ctx, name, func(u User, raw map[string]any) (bool, error) {
		if slices.Contains(fingerprints(u), fp) {
			return false, nil
		}
		raw["public_keys"] = append(slices.Clone(u.PublicKeys), strings.TrimSpace(line))
		if reg, ok := u.Registry(); ok {
			reg[fp] = rec
			if err := putRegistry(raw, reg); err != nil {
				return false, err
			}
		}
		return true, nil
	}, func(before, after User) error {
		got := fingerprints(after)
		if !slices.Contains(got, fp) {
			return fmt.Errorf("re-read %s: new key %s is not on the account", name, fp)
		}
		for _, old := range fingerprints(before) {
			if !slices.Contains(got, old) {
				return fmt.Errorf("re-read %s: existing key %s disappeared (concurrent edit?)", name, old)
			}
		}
		return nil
	})
}

// RemoveKey de-authorizes every entry with fingerprint and drops its record. Removing the
// last key is refused: it would lock the partner out with nothing to fall back to.
func (c *Client) RemoveKey(ctx context.Context, name, fingerprint string) error {
	return c.modify(ctx, name, func(u User, raw map[string]any) (bool, error) {
		var keep []string
		found := false
		for _, k := range u.Keys() {
			if k.ParseError == "" && k.Fingerprint == fingerprint {
				found = true
				continue
			}
			keep = append(keep, k.Line)
		}
		if !found {
			return false, fmt.Errorf("remove key: %s is not on %s", fingerprint, name)
		}
		if len(keep) == 0 {
			return false, fmt.Errorf("remove key: %s is the only key on %s; refusing to leave the account with none", fingerprint, name)
		}
		raw["public_keys"] = keep
		if reg, ok := u.Registry(); ok {
			delete(reg, fingerprint)
			return true, putRegistry(raw, reg)
		}
		return true, nil
	}, func(before, after User) error {
		got := fingerprints(after)
		if slices.Contains(got, fingerprint) {
			return fmt.Errorf("re-read %s: key %s is still on the account", name, fingerprint)
		}
		for _, old := range fingerprints(before) {
			if old != fingerprint && !slices.Contains(got, old) {
				return fmt.Errorf("re-read %s: key %s disappeared as well (concurrent edit?)", name, old)
			}
		}
		return nil
	})
}

func putRegistry(raw map[string]any, reg map[string]KeyRecord) error {
	var ai additionalInfo
	ai.Keyrot.Keys = reg
	b, err := json.Marshal(ai)
	if err != nil {
		return err
	}
	raw["additional_info"] = string(b)
	return nil
}

// DefenderHost is an IP the gateway's brute-force defender is tracking or has banned.
type DefenderHost struct {
	ID       string    `json:"id"`
	IP       string    `json:"ip"`
	Score    int       `json:"score"`
	BanTime  time.Time `json:"-"`
	BannedTo string    `json:"ban_time,omitempty"`
}

// Banned reports whether the host is currently banned.
func (h DefenderHost) Banned() bool { return h.BannedTo != "" }

// DefenderHosts lists hosts with a defender score or ban.
func (c *Client) DefenderHosts(ctx context.Context) ([]DefenderHost, error) {
	var hosts []DefenderHost
	if err := c.do(ctx, http.MethodGet, "/defender/hosts", nil, &hosts); err != nil {
		return nil, err
	}
	for i := range hosts {
		if hosts[i].BannedTo != "" {
			hosts[i].BanTime, _ = time.Parse(time.RFC3339, hosts[i].BannedTo)
		}
	}
	return hosts, nil
}
