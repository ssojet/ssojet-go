package management

import (
	"context"
	"net/http"
	"net/url"
)

// User is an SSOJet user profile.
type User struct {
	ID          string           `json:"id"`
	Email       string           `json:"email"`
	FirstName   string           `json:"first_name"`
	LastName    string           `json:"last_name"`
	Phone       string           `json:"phone"`
	AvatarURL   string           `json:"avatar_url"`
	IsActive    bool             `json:"is_active"`
	Source      string           `json:"source"`
	Metadata    map[string]any   `json:"user_metadata,omitempty"`
	Identities  []Identity       `json:"identities,omitempty"`
	Tenants     []UserMembership `json:"tenants,omitempty"`
	LastLoginAt string           `json:"last_login_at,omitempty"`
	CreatedAt   string           `json:"created_at,omitempty"`
	ModifiedAt  string           `json:"modified_at,omitempty"`
}

// Membership returns the user's membership of a tenant, when listed.
func (u *User) Membership(tenantID string) (UserMembership, bool) {
	for _, m := range u.Tenants {
		if m.TenantID == tenantID {
			return m, true
		}
	}
	return UserMembership{}, false
}

// Identity is a way the user signs in (a connection or provider).
type Identity struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	FirstName  string `json:"first_name,omitempty"`
	LastName   string `json:"last_name,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

// UserMembership is a user's membership of one tenant.
type UserMembership struct {
	TenantID   string `json:"tenant_id"`
	TenantName string `json:"tenant_name"`
	// Status is "active", or "pending" for an invitation not yet accepted.
	Status string    `json:"status"`
	Roles  []RoleRef `json:"roles"`
}

// RoleRef names a role held in a tenant.
type RoleRef struct {
	ID          string   `json:"role_id"`
	Name        string   `json:"role_name"`
	Permissions []string `json:"permissions,omitempty"`
}

// UserTenant is a tenant a user belongs to, with the user's roles in it.
type UserTenant struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Domains    []string     `json:"domains"`
	ExternalID string       `json:"external_id,omitempty"`
	IsActive   bool         `json:"is_active"`
	Roles      []RoleRef    `json:"roles"`
	Rules      *TenantRules `json:"rules,omitempty"`
}

// ListUsersParams filters and pages the user list.
type ListUsersParams struct {
	ListParams
	// Email matches one address exactly.
	Email string
	// Search matches SearchField (or the API's default fields).
	Search      string
	SearchField string
}

// CreateUserParams are the fields of a new user.
type CreateUserParams struct {
	Email     string         `json:"email"`
	FirstName string         `json:"first_name,omitempty"`
	LastName  string         `json:"last_name,omitempty"`
	Phone     string         `json:"phone,omitempty"`
	AvatarURL string         `json:"avatar_url,omitempty"`
	IsActive  *bool          `json:"is_active,omitempty"`
	Metadata  map[string]any `json:"user_metadata,omitempty"`
}

// UpdateUserParams changes a user; nil fields are left unchanged.
type UpdateUserParams struct {
	Email     *string        `json:"email,omitempty"`
	FirstName *string        `json:"first_name,omitempty"`
	LastName  *string        `json:"last_name,omitempty"`
	Phone     *string        `json:"phone,omitempty"`
	AvatarURL *string        `json:"avatar_url,omitempty"`
	IsActive  *bool          `json:"is_active,omitempty"`
	Metadata  map[string]any `json:"user_metadata,omitempty"`
}

// UsersService manages users.
type UsersService struct{ c *Client }

type userList struct {
	Users      []User `json:"users"`
	NextCursor string `json:"next_cursor"`
}

// List returns one page of users.
func (s *UsersService) List(ctx context.Context, params *ListUsersParams) (*Page[User], error) {
	var q url.Values
	if params == nil {
		q = url.Values{}
	} else {
		q = params.ListParams.values()
		setIf(q, "email", params.Email)
		setIf(q, "search", params.Search)
		setIf(q, "search_field", params.SearchField)
	}
	var out userList
	if err := s.c.do(ctx, http.MethodGet, "/users", q, nil, &out); err != nil {
		return nil, err
	}
	return &Page[User]{Data: out.Users, NextCursor: out.NextCursor}, nil
}

// All iterates over every user matching params, from params.Cursor on.
func (s *UsersService) All(ctx context.Context, params *ListUsersParams) *Iterator[User] {
	p := ListUsersParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[User], error) {
		p.Cursor = cursor
		return s.List(ctx, &p)
	})
}

// Get returns a user.
func (s *UsersService) Get(ctx context.Context, userID string) (*User, error) {
	if err := requireIDs(userID); err != nil {
		return nil, err
	}
	var out User
	if err := s.c.do(ctx, http.MethodGet, path("users", userID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Create creates a user.
func (s *UsersService) Create(ctx context.Context, params CreateUserParams) (*User, error) {
	var out User
	if err := s.c.do(ctx, http.MethodPost, "/users", nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update changes a user.
func (s *UsersService) Update(ctx context.Context, userID string, params UpdateUserParams) (*User, error) {
	if err := requireIDs(userID); err != nil {
		return nil, err
	}
	var out User
	if err := s.c.do(ctx, http.MethodPut, path("users", userID), nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete deletes a user.
func (s *UsersService) Delete(ctx context.Context, userID string) error {
	if err := requireIDs(userID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("users", userID), nil, nil, nil)
}

type userTenantList struct {
	Tenants []UserTenant `json:"tenants"`
}

func (s *UsersService) tenantList(ctx context.Context, userID, sub string) ([]UserTenant, error) {
	if err := requireIDs(userID); err != nil {
		return nil, err
	}
	var out userTenantList
	if err := s.c.do(ctx, http.MethodGet, path("users", userID, sub), nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Tenants, nil
}

// Tenants lists the tenants a user belongs to, with the user's roles.
func (s *UsersService) Tenants(ctx context.Context, userID string) ([]UserTenant, error) {
	return s.tenantList(ctx, userID, "tenants")
}

// Roles lists a user's roles, grouped by tenant.
func (s *UsersService) Roles(ctx context.Context, userID string) ([]UserTenant, error) {
	return s.tenantList(ctx, userID, "roles")
}

// Permissions lists a user's permissions, grouped by tenant and role (see
// RoleRef.Permissions).
func (s *UsersService) Permissions(ctx context.Context, userID string) ([]UserTenant, error) {
	return s.tenantList(ctx, userID, "permissions")
}

// AssignRoles sets the user's roles in a tenant.
func (s *UsersService) AssignRoles(ctx context.Context, userID, tenantID string, roleIDs []string) (*User, error) {
	if err := requireIDs(userID, tenantID); err != nil {
		return nil, err
	}
	body := map[string]any{"tenant_id": tenantID, "role_ids": nonNil(roleIDs)}
	var out User
	if err := s.c.do(ctx, http.MethodPut, path("users", userID, "roles"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func setIf(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
