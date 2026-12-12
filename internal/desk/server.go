package desk

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Server is the desk's HTTP API, persisted to one JSON file.
type Server struct {
	mu      sync.Mutex
	path    string
	now     func() time.Time // sim clock
	tickets map[string]*Ticket
	next    int
}

type stored struct {
	Next    int       `json:"next"`
	Tickets []*Ticket `json:"tickets"`
}

// NewServer loads (or starts) the desk stored at path. now is the sim clock.
func NewServer(path string, now func() time.Time) (*Server, error) {
	s := &Server{path: path, now: now, tickets: map[string]*Ticket{}, next: 1}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var st stored
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("desk %s: %w", path, err)
	}
	for _, t := range st.Tickets {
		s.tickets[t.ID] = t
	}
	s.next = max(st.Next, 1)
	return s, nil
}

func (s *Server) persist() error {
	st := stored{Next: s.next}
	for _, t := range s.tickets {
		st.Tickets = append(st.Tickets, t)
	}
	sort.Slice(st.Tickets, func(i, j int) bool { return st.Tickets[i].ID < st.Tickets[j].ID })
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(s.path), "."+filepath.Base(s.path)+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Handler returns the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /tickets", s.list)
	mux.HandleFunc("POST /tickets", s.create)
	mux.HandleFunc("GET /tickets/{id}", s.get)
	mux.HandleFunc("POST /tickets/{id}/comments", s.comment)
	return mux
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	var he httpError
	if errors.As(err, &he) {
		reply(w, he.code, map[string]string{"error": he.msg})
		return
	}
	reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

// caller is who is calling: EDT (sees everything), a partner or a vendor (each sees its own).
type caller struct {
	user, account string
	vendor        bool
}

// identity returns the caller.
func identity(r *http.Request) (caller, error) {
	user := r.Header.Get("X-Desk-User")
	switch {
	case user == UserEDT:
		return caller{user: user}, nil
	case strings.HasPrefix(user, "partner:") && len(user) > len("partner:"):
		return caller{user: user, account: strings.TrimPrefix(user, "partner:")}, nil
	case strings.HasPrefix(user, "vendor:") && len(user) > len("vendor:"):
		return caller{user: user, account: strings.TrimPrefix(user, "vendor:"), vendor: true}, nil
	}
	return caller{}, httpError{http.StatusUnauthorized, `X-Desk-User must be "edt", "partner:<account>" or "vendor:<name>"`}
}

func (s *Server) visible(t *Ticket, c caller) bool {
	if c.account == "" {
		return true
	}
	return t.Account == c.account && (t.Kind == KindOurKey) == c.vendor
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	c, err := identity(r)
	if err != nil {
		fail(w, err)
		return
	}
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Ticket{}
	for _, t := range s.tickets {
		if !s.visible(t, c) {
			continue
		}
		if a := q.Get("account"); a != "" && t.Account != a {
			continue
		}
		if st := q.Get("status"); st != "" && t.Status != st {
			continue
		}
		if q.Get("open") == "1" && t.Closed() {
			continue
		}
		if ref := q.Get("ref"); ref != "" && t.Ref != ref {
			continue
		}
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	reply(w, http.StatusOK, out)
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	c, err := identity(r)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[r.PathValue("id")]
	if !ok || !s.visible(t, c) {
		fail(w, httpError{http.StatusNotFound, "no such ticket"})
		return
	}
	reply(w, http.StatusOK, t)
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	c, err := identity(r)
	if err != nil {
		fail(w, err)
		return
	}
	var nt NewTicket
	if err := json.NewDecoder(r.Body).Decode(&nt); err != nil || nt.Account == "" || nt.Subject == "" {
		fail(w, httpError{http.StatusBadRequest, "need account and subject"})
		return
	}
	if c.vendor || (c.account != "" && (nt.Account != c.account || nt.Kind == KindOurKey)) {
		fail(w, httpError{http.StatusForbidden, "partners open tickets for their own account only; vendors answer ours"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	t := &Ticket{ID: fmt.Sprintf("TKT-%04d", s.next), Account: nt.Account, Kind: nt.Kind, Subject: nt.Subject,
		Priority: nt.Priority, Ref: nt.Ref, Status: StatusOpen, Created: now, Updated: now, Comments: []Comment{}}
	if t.Priority == "" {
		t.Priority = "normal"
	}
	s.next++
	if nt.Body != "" || nt.Action != "" || nt.PublicKey != "" {
		add(t, c.user, NewComment{Action: nt.Action, Body: nt.Body, PublicKey: nt.PublicKey}, now)
	}
	s.tickets[t.ID] = t
	if err := s.persist(); err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, t)
}

func (s *Server) comment(w http.ResponseWriter, r *http.Request) {
	c, err := identity(r)
	if err != nil {
		fail(w, err)
		return
	}
	var nc NewComment
	if err := json.NewDecoder(r.Body).Decode(&nc); err != nil || (nc.Body == "" && nc.Action == "" && nc.PublicKey == "") {
		fail(w, httpError{http.StatusBadRequest, "empty comment"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[r.PathValue("id")]
	if !ok || !s.visible(t, c) {
		fail(w, httpError{http.StatusNotFound, "no such ticket"})
		return
	}
	if t.Closed() {
		fail(w, httpError{http.StatusConflict, "ticket is " + t.Status})
		return
	}
	add(t, c.user, nc, s.now().UTC())
	if err := s.persist(); err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, t)
}

// add appends a comment and moves the status: whoever spoke last is waiting on the other side.
func add(t *Ticket, user string, nc NewComment, now time.Time) {
	t.Comments = append(t.Comments, Comment{ID: len(t.Comments) + 1, At: now, Author: user, Action: nc.Action, Body: nc.Body, PublicKey: nc.PublicKey})
	t.Updated = now
	switch {
	case nc.Action == ActionClose && user == UserEDT:
		t.Status = StatusResolved
	case user == UserEDT:
		t.Status = StatusWaitingOnPartner
	default:
		t.Status = StatusWaitingOnEDT
	}
	if nc.Action == ActionEscalation {
		t.Priority = "high"
	}
}
