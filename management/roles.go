package management

import (
	"context"
	"net/http"
)

// Role is a named set of permissions.
type Role struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	IsActive      bool     `json:"is_active"`
	PermissionIDs []string `json:"permission_ids,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
	ModifiedAt    string   `json:"modified_at,omitempty"`
}

// CreateRoleParams are the fields of a new role.
type CreateRoleParams struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Inactive creates the role disabled.
	Inactive      bool     `json:"-"`
	PermissionIDs []string `json:"permission_ids,omitempty"`
}

// UpdateRoleParams change a role; nil fields are left unchanged.
type UpdateRoleParams struct {
	Name          *string  `json:"name,omitempty"`
	Description   *string  `json:"description,omitempty"`
	IsActive      *bool    `json:"is_active,omitempty"`
	PermissionIDs []string `json:"permission_ids,omitempty"`
}

// RolesService manages roles.
type RolesService struct{ c *Client }

type roleList struct {
	Roles      []Role `json:"roles"`
	NextCursor string `json:"next_cursor"`
}

// List returns one page of roles.
func (s *RolesService) List(ctx context.Context, params *ListParams) (*Page[Role], error) {
	var out roleList
	if err := s.c.do(ctx, http.MethodGet, "/roles", params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[Role]{Data: out.Roles, NextCursor: out.NextCursor}, nil
}

// All iterates over every role.
func (s *RolesService) All(ctx context.Context, params *ListParams) *Iterator[Role] {
	p := ListParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[Role], error) {
		p.Cursor = cursor
		return s.List(ctx, &p)
	})
}

// Get returns a role.
func (s *RolesService) Get(ctx context.Context, roleID string) (*Role, error) {
	if err := requireIDs(roleID); err != nil {
		return nil, err
	}
	var out Role
	if err := s.c.do(ctx, http.MethodGet, path("roles", roleID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Create creates a role.
func (s *RolesService) Create(ctx context.Context, params CreateRoleParams) (*Role, error) {
	body := map[string]any{"name": params.Name, "is_active": !params.Inactive}
	if params.Description != "" {
		body["description"] = params.Description
	}
	if len(params.PermissionIDs) > 0 {
		body["permission_ids"] = params.PermissionIDs
	}
	var out Role
	if err := s.c.do(ctx, http.MethodPost, "/roles", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update changes a role.
func (s *RolesService) Update(ctx context.Context, roleID string, params UpdateRoleParams) (*Role, error) {
	if err := requireIDs(roleID); err != nil {
		return nil, err
	}
	body := struct {
		ID string `json:"id"`
		UpdateRoleParams
	}{roleID, params}
	var out Role
	if err := s.c.do(ctx, http.MethodPut, path("roles", roleID), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete deletes a role.
func (s *RolesService) Delete(ctx context.Context, roleID string) error {
	if err := requireIDs(roleID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("roles", roleID), nil, nil, nil)
}

// AssignPermissions sets the permissions of a role.
func (s *RolesService) AssignPermissions(ctx context.Context, roleID string, permissionIDs []string) (*Role, error) {
	if err := requireIDs(roleID); err != nil {
		return nil, err
	}
	body := map[string]any{"id": roleID, "permission_ids": nonNil(permissionIDs)}
	var out Role
	if err := s.c.do(ctx, http.MethodPut, "/roles/assignpermission", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
