// Package desk is the world's partner ticket desk: the channel between the EDT team and a trading
// partner's people, the way a real key change goes by ticket or email.
//
// Tickets carry free text for humans plus a structured action, like a portal form, so both sides
// can be automated: keyrot (the EDT side) asks for a key; a partner bot answers with a public key
// days later, asks a question, or goes silent. All times are sim time (see internal/simclock).
//
// The desk is a lab service: identity is a header (X-Desk-User: "edt" or "partner:<account>"),
// not authentication. A partner sees and writes only its own account's tickets.
package desk

import (
	"time"
)

// Ticket statuses.
const (
	StatusOpen             = "open"               // new, nobody has answered
	StatusWaitingOnPartner = "waiting_on_partner" // EDT spoke last
	StatusWaitingOnEDT     = "waiting_on_edt"     // the partner spoke last
	StatusResolved         = "resolved"
	StatusRejected         = "rejected"
)

// Actions: the structured part of a comment.
const (
	// EDT -> partner
	ActionRequestKey    = "request_new_key"      // please send a new public key (ed25519)
	ActionKeyRejected   = "key_rejected"         // your key failed policy/parsing; Body says why
	ActionKeyInstalled  = "key_installed"        // new key added next to the old one: please switch
	ActionOldKeyInUse   = "old_key_still_in_use" // a server of yours still logs in with the old key
	ActionRemovalNotice = "old_key_removal_notice"
	ActionOldKeyRemoved = "old_key_removed"
	ActionReminder      = "reminder"
	ActionEscalation    = "escalation"
	ActionAnswer        = "answer" // reply to a partner question
	ActionClose         = "close"
	ActionNote          = "note"
	// partner -> EDT
	ActionPublicKey = "public_key" // PublicKey holds the authorized_keys line
	ActionSwitched  = "switched"   // we now log in with the new key
	ActionQuestion  = "question"
	ActionAck       = "ack"
)

// Ticket kinds.
const KindKeyRotation = "key_rotation"

// Users.
const UserEDT = "edt"

// PartnerUser is the desk identity of a partner account.
func PartnerUser(account string) string { return "partner:" + account }

// Ticket is one conversation with one partner account.
type Ticket struct {
	ID       string    `json:"id"`
	Account  string    `json:"account"`
	Kind     string    `json:"kind"`
	Subject  string    `json:"subject"`
	Priority string    `json:"priority,omitempty"` // normal | high
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
	Updated  time.Time `json:"updated"`
	// Ref links the ticket to the EDT side's own record (e.g. a keyrot campaign run id).
	Ref      string    `json:"ref,omitempty"`
	Comments []Comment `json:"comments"`
}

// Comment is one message on a ticket.
type Comment struct {
	ID        int       `json:"id"`
	At        time.Time `json:"at"`
	Author    string    `json:"author"`
	Action    string    `json:"action,omitempty"`
	Body      string    `json:"body,omitempty"`
	PublicKey string    `json:"public_key,omitempty"`
}

// Last returns the most recent comment (zero Comment if none).
func (t Ticket) Last() Comment {
	if len(t.Comments) == 0 {
		return Comment{}
	}
	return t.Comments[len(t.Comments)-1]
}

// Closed reports whether the ticket is resolved or rejected.
func (t Ticket) Closed() bool { return t.Status == StatusResolved || t.Status == StatusRejected }

// NewTicket is the body of POST /tickets.
type NewTicket struct {
	Account  string `json:"account"`
	Kind     string `json:"kind"`
	Subject  string `json:"subject"`
	Priority string `json:"priority,omitempty"`
	Ref      string `json:"ref,omitempty"`
	// First comment.
	Action    string `json:"action,omitempty"`
	Body      string `json:"body,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}

// NewComment is the body of POST /tickets/{id}/comments.
type NewComment struct {
	Action    string `json:"action,omitempty"`
	Body      string `json:"body,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}
