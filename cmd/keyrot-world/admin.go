package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// admin is the gateway administrators' own access (admin user + password -> short-lived JWT).
// The EDT team does not get this; they get the API key that ensureAPIKey hands over.
type admin struct {
	base  string
	token string
	http  *http.Client
}

func login(base, user, password string) (*admin, error) {
	a := &admin{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 15 * time.Second}}
	var lastErr error
	for i := 0; i < 30; i++ { // the gateway may still be starting
		req, _ := http.NewRequest(http.MethodGet, a.base+"/api/v2/token", nil)
		req.SetBasicAuth(user, password)
		resp, err := a.http.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var t struct {
					AccessToken string `json:"access_token"`
				}
				if err := json.Unmarshal(body, &t); err != nil || t.AccessToken == "" {
					return nil, fmt.Errorf("token response: %s", body)
				}
				a.token = t.AccessToken
				return a, nil
			}
			lastErr = fmt.Errorf("admin login: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				return nil, lastErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(time.Second)
	}
	return nil, lastErr
}

func (a *admin) do(method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+"/api/v2"+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// ensureAPIKey hands the EDT team an admin-scoped API key, once. An existing key file that
// still works is kept, so keyrot's config does not change across re-seeds.
func ensureAPIKey(a *admin, stateDir string) (string, error) {
	path := filepath.Join(stateDir, "gateway.apikey")
	if b, err := os.ReadFile(path); err == nil {
		key := strings.TrimSpace(string(b))
		req, _ := http.NewRequest(http.MethodGet, a.base+"/api/v2/users?limit=1", nil)
		req.Header.Set("X-SFTPGO-API-KEY", key)
		if resp, err := a.http.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return path, nil
			}
		}
	}
	// API keys act on behalf of an admin only if that admin allows it.
	var adm map[string]any
	if _, err := a.do(http.MethodGet, "/admins/admin", nil, &adm); err != nil {
		return "", err
	}
	filters, _ := adm["filters"].(map[string]any)
	if filters == nil {
		filters = map[string]any{}
	}
	filters["allow_api_key_auth"] = true
	adm["filters"] = filters
	if _, err := a.do(http.MethodPut, "/admins/admin", adm, nil); err != nil {
		return "", err
	}
	var created struct {
		Key string `json:"key"`
	}
	body := map[string]any{"name": "keyrot-edt-" + time.Now().UTC().Format("20060102T150405Z"), "scope": 1, "admin": "admin",
		"description": "EDT team key automation (keyrot): read partner accounts, add/remove partner public keys"}
	if _, err := a.do(http.MethodPost, "/apikeys", body, &created); err != nil {
		return "", err
	}
	if created.Key == "" {
		return "", fmt.Errorf("gateway returned no API key")
	}
	if err := os.WriteFile(path, []byte(created.Key+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (a *admin) deleteAllUsers() error {
	var users []struct {
		Username string `json:"username"`
	}
	if _, err := a.do(http.MethodGet, "/users?limit=500", nil, &users); err != nil {
		return err
	}
	for _, u := range users {
		if _, err := a.do(http.MethodDelete, "/users/"+url.PathEscape(u.Username), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// clearDefender lifts every ban and score, so a re-seed starts with a clean brute-force state.
func (a *admin) clearDefender() error {
	var hosts []struct {
		ID string `json:"id"`
	}
	if _, err := a.do(http.MethodGet, "/defender/hosts", nil, &hosts); err != nil {
		return err
	}
	for _, h := range hosts {
		if _, err := a.do(http.MethodDelete, "/defender/hosts/"+url.PathEscape(h.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}
