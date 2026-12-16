package management

import (
	"context"
	"net/http"
	"time"
)

// PortalSession is an admin portal session: a link that lets a tenant's IT
// administrator configure SSO and directories for that tenant.
type PortalSession struct {
	// URL opens the portal. It carries Token: treat it as a secret and give
	// it only to the tenant's administrator.
	URL       string     `json:"admin_sso_portal_url"`
	Token     string     `json:"admin_session_token"`
	ExpiresAt *time.Time `json:"expiry_time,omitempty"`
}

// AdminPortalService creates admin portal sessions and links.
type AdminPortalService struct{ c *Client }

// CreateSession starts an admin portal session for a tenant. duration, when
// not empty, is passed to SSOJet as is (for example "1h").
func (s *AdminPortalService) CreateSession(ctx context.Context, tenantID, duration string) (*PortalSession, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if duration != "" {
		body["duration"] = duration
	}
	var out PortalSession
	if err := s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "admin-session"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSession returns the tenant's current admin portal session.
func (s *AdminPortalService) GetSession(ctx context.Context, tenantID string) (*PortalSession, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out PortalSession
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "admin-session"), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeSession ends the tenant's admin portal session.
func (s *AdminPortalService) RevokeSession(ctx context.Context, tenantID string) error {
	if err := requireIDs(tenantID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("tenants", tenantID, "admin-session"), nil, nil, nil)
}

// GenerateLink returns a one-hour admin portal link for a tenant.
func (s *AdminPortalService) GenerateLink(ctx context.Context, tenantID string) (*PortalSession, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out PortalSession
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "portal", "generate_link"), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
