package management

import (
	"context"
	"errors"
	"net/http"
)

// MembersService manages the members of tenants.
type MembersService struct{ c *Client }

// List returns one page of a tenant's members, with their roles (see
// User.Membership).
func (s *MembersService) List(ctx context.Context, tenantID string, params *ListParams) (*Page[User], error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out userList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "users", "list"), params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[User]{Data: out.Users, NextCursor: out.NextCursor}, nil
}

// All iterates over every member of a tenant.
func (s *MembersService) All(ctx context.Context, tenantID string, params *ListParams) *Iterator[User] {
	p := ListParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[User], error) {
		p.Cursor = cursor
		return s.List(ctx, tenantID, &p)
	})
}

var errNoUserIDs = errors.New("management: at least one user ID is required")

// Add adds existing users to a tenant as active members, with no roles.
func (s *MembersService) Add(ctx context.Context, tenantID string, userIDs ...string) error {
	if err := requireIDs(tenantID); err != nil {
		return err
	}
	if len(userIDs) == 0 {
		return errNoUserIDs
	}
	return s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "users"), nil, map[string]any{"user_ids": userIDs}, nil)
}

// Remove removes members from a tenant. SSOJet refuses to remove a tenant's
// last owner: the APIError then has Code "last_owner".
func (s *MembersService) Remove(ctx context.Context, tenantID string, userIDs ...string) error {
	if err := requireIDs(tenantID); err != nil {
		return err
	}
	if len(userIDs) == 0 {
		return errNoUserIDs
	}
	return s.c.do(ctx, http.MethodDelete, path("tenants", tenantID, "users"), nil, map[string]any{"user_ids": userIDs}, nil)
}

// Roles returns a member's roles in a tenant.
func (s *MembersService) Roles(ctx context.Context, tenantID, userID string) ([]Role, error) {
	if err := requireIDs(tenantID, userID); err != nil {
		return nil, err
	}
	var out roleList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "users", userID, "roles"), nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Roles, nil
}

// AssignRoles sets a member's roles in a tenant.
func (s *MembersService) AssignRoles(ctx context.Context, tenantID, userID string, roleIDs []string) error {
	if err := requireIDs(tenantID, userID); err != nil {
		return err
	}
	body := map[string]any{"tenant_id": tenantID, "role_ids": nonNil(roleIDs)}
	return s.c.do(ctx, http.MethodPost, path("tenants", tenantID, "users", userID, "roles"), nil, body, nil)
}
