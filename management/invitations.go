package management

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// Person is an invitee or inviter.
type Person struct {
	Email     string `json:"email"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
}

// InviteParams describe an invitation to a tenant.
type InviteParams struct {
	Invitee Person
	// Inviter is shown in the invitation email.
	Inviter Person
	// RoleIDs: at least one role.
	RoleIDs []string
	// ExpiresIn defaults to 7 days on SSOJet's side.
	ExpiresIn time.Duration
	// SuppressEmail skips SSOJet's invitation email: deliver
	// CreatedInvitation.URL yourself.
	SuppressEmail bool
}

// Invitation is a pending invitation.
type Invitation struct {
	ID         string    `json:"id"`
	Email      string    `json:"email"`
	Status     string    `json:"status"`
	Roles      []RoleRef `json:"roles"`
	CreatedAt  string    `json:"created_at,omitempty"`
	ModifiedAt string    `json:"modified_at,omitempty"`
}

// CreatedInvitation is a new or re-sent invitation.
type CreatedInvitation struct {
	ID        string     `json:"invitation_id"`
	TenantID  string     `json:"tenant_id"`
	Invitee   Person     `json:"invitee"`
	Inviter   Person     `json:"inviter"`
	RoleIDs   []string   `json:"role_ids"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	EmailSent bool       `json:"send_invitation_email"`
	// URL is the accept link, including its secret: anyone holding it can
	// join the tenant. Do not log it or send it anywhere but to the invitee.
	URL string `json:"invitation_url"`
}

// AcceptedInvitation is the result of accepting an invitation.
type AcceptedInvitation struct {
	Accepted     bool   `json:"accepted"`
	InvitationID string `json:"invitation_id"`
	TenantID     string `json:"tenant_id"`
	TenantName   string `json:"tenant_name"`
	Email        string `json:"email"`
	MemberName   string `json:"member_name"`
	Status       string `json:"status"`
	LoginURL     string `json:"login_url"`
}

// ListInvitationsParams filter and page invitations.
type ListInvitationsParams struct {
	ListParams
	// Status defaults to "pending".
	Status string
}

// InvitationsService manages tenant invitations.
type InvitationsService struct{ c *Client }

// Invite invites someone to a tenant.
func (s *InvitationsService) Invite(ctx context.Context, tenantID string, params InviteParams) (*CreatedInvitation, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	if params.Invitee.Email == "" || params.Inviter.Email == "" || len(params.RoleIDs) == 0 {
		return nil, errors.New("management: an invitation needs invitee and inviter emails and at least one role")
	}
	body := map[string]any{
		"invitee":               params.Invitee,
		"inviter":               params.Inviter,
		"role_ids":              params.RoleIDs,
		"send_invitation_email": !params.SuppressEmail,
	}
	if params.ExpiresIn > 0 {
		body["expire_in_minutes"] = int(params.ExpiresIn / time.Minute)
	}
	var out CreatedInvitation
	if err := s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "invitations"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type invitationList struct {
	Invitation  []Invitation `json:"invitation"`
	Invitations []Invitation `json:"invitations"`
	NextCursor  string       `json:"next_cursor"`
}

// List returns one page of a tenant's invitations, newest first.
func (s *InvitationsService) List(ctx context.Context, tenantID string, params *ListInvitationsParams) (*Page[Invitation], error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	q := url.Values{}
	status := "pending"
	if params != nil {
		q = params.ListParams.values()
		if params.Status != "" {
			status = params.Status
		}
	}
	q.Set("status", status)
	var out invitationList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "invitations"), q, nil, &out); err != nil {
		return nil, err
	}
	data := out.Invitation
	if data == nil {
		data = out.Invitations
	}
	return &Page[Invitation]{Data: data, NextCursor: out.NextCursor}, nil
}

// All iterates over every invitation of a tenant matching params.
func (s *InvitationsService) All(ctx context.Context, tenantID string, params *ListInvitationsParams) *Iterator[Invitation] {
	p := ListInvitationsParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[Invitation], error) {
		p.Cursor = cursor
		return s.List(ctx, tenantID, &p)
	})
}

// Resend sends the invitation email again with a new link; the old link
// stops working. The expiry is not extended.
func (s *InvitationsService) Resend(ctx context.Context, tenantID, invitationID string) (*CreatedInvitation, error) {
	if err := requireIDs(tenantID, invitationID); err != nil {
		return nil, err
	}
	var out CreatedInvitation
	body := map[string]any{"invitation_id": invitationID}
	if err := s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "invitations", "resend"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Revoke cancels a pending invitation.
func (s *InvitationsService) Revoke(ctx context.Context, tenantID, invitationID string) error {
	if err := requireIDs(tenantID, invitationID); err != nil {
		return err
	}
	q := url.Values{"invitation_id": {invitationID}}
	return s.c.do(ctx, http.MethodDelete, path("tenants", tenantID, "invitations"), q, nil, nil)
}

// Accept accepts an invitation with the token from its link.
func (s *InvitationsService) Accept(ctx context.Context, tenantID, invitationID, invitationToken string) (*AcceptedInvitation, error) {
	if err := requireIDs(tenantID, invitationID, invitationToken); err != nil {
		return nil, err
	}
	body := map[string]any{"invitation_id": invitationID, "invitation_token": invitationToken}
	var out AcceptedInvitation
	if err := s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "invitations", "accept"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
