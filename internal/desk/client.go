package desk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to the desk as one user ("edt" or "partner:<account>").
type Client struct {
	BaseURL string
	User    string
	HTTP    *http.Client
}

// NewClient returns a desk client.
func NewClient(baseURL, user string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), User: user, HTTP: &http.Client{Timeout: 10 * time.Second}}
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
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Desk-User", c.User)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("desk %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("desk %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Filter selects tickets in List.
type Filter struct {
	Account  string
	Status   string
	Ref      string
	OpenOnly bool
}

// List returns the tickets the caller can see that match f.
func (c *Client) List(ctx context.Context, f Filter) ([]Ticket, error) {
	q := url.Values{}
	if f.Account != "" {
		q.Set("account", f.Account)
	}
	if f.Status != "" {
		q.Set("status", f.Status)
	}
	if f.Ref != "" {
		q.Set("ref", f.Ref)
	}
	if f.OpenOnly {
		q.Set("open", "1")
	}
	var out []Ticket
	err := c.do(ctx, http.MethodGet, "/tickets?"+q.Encode(), nil, &out)
	return out, err
}

// Get fetches one ticket.
func (c *Client) Get(ctx context.Context, id string) (Ticket, error) {
	var t Ticket
	err := c.do(ctx, http.MethodGet, "/tickets/"+url.PathEscape(id), nil, &t)
	return t, err
}

// Create opens a ticket.
func (c *Client) Create(ctx context.Context, nt NewTicket) (Ticket, error) {
	var t Ticket
	err := c.do(ctx, http.MethodPost, "/tickets", nt, &t)
	return t, err
}

// Comment adds a comment and returns the updated ticket.
func (c *Client) Comment(ctx context.Context, id string, nc NewComment) (Ticket, error) {
	var t Ticket
	err := c.do(ctx, http.MethodPost, "/tickets/"+url.PathEscape(id)+"/comments", nc, &t)
	return t, err
}
