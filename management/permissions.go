package management

import (
	"context"
	"net/http"
)

// Permission is a named capability that roles grant.
type Permission struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IsActive    bool   `json:"is_active"`
	CreatedAt   string `json:"created_at,omitempty"`
	ModifiedAt  string `json:"modified_at,omitempty"`
}

// CreatePermissionParams are the fields of a new permission.
type CreatePermissionParams struct {
	Name        string
	Description string
	// Inactive creates the permission disabled.
	Inactive bool
	// IsDefault grants the permission by default.
	IsDefault bool
}

// UpdatePermissionParams change a permission; nil fields are left unchanged.
type UpdatePermissionParams struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	IsActive    *bool   `json:"is_active,omitempty"`
}

// PermissionsService manages permissions.
type PermissionsService struct{ c *Client }

type permissionList struct {
	Permissions []Permission `json:"permissions"`
	NextCursor  string       `json:"next_cursor"`
}

// List returns one page of permissions.
func (s *PermissionsService) List(ctx context.Context, params *ListParams) (*Page[Permission], error) {
	var out permissionList
	if err := s.c.do(ctx, http.MethodGet, "/permissions", params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[Permission]{Data: out.Permissions, NextCursor: out.NextCursor}, nil
}

// All iterates over every permission.
func (s *PermissionsService) All(ctx context.Context, params *ListParams) *Iterator[Permission] {
	p := ListParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[Permission], error) {
		p.Cursor = cursor
		return s.List(ctx, &p)
	})
}

// Get returns a permission.
func (s *PermissionsService) Get(ctx context.Context, permissionID string) (*Permission, error) {
	if err := requireIDs(permissionID); err != nil {
		return nil, err
	}
	var out Permission
	if err := s.c.do(ctx, http.MethodGet, path("permissions", permissionID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Create creates a permission.
func (s *PermissionsService) Create(ctx context.Context, params CreatePermissionParams) (*Permission, error) {
	body := map[string]any{"name": params.Name, "is_active": !params.Inactive, "is_default": params.IsDefault}
	if params.Description != "" {
		body["description"] = params.Description
	}
	var out Permission
	if err := s.c.do(ctx, http.MethodPost, "/permissions", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update changes a permission.
func (s *PermissionsService) Update(ctx context.Context, permissionID string, params UpdatePermissionParams) (*Permission, error) {
	if err := requireIDs(permissionID); err != nil {
		return nil, err
	}
	var out Permission
	if err := s.c.do(ctx, http.MethodPut, path("permissions", permissionID), nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete deletes a permission.
func (s *PermissionsService) Delete(ctx context.Context, permissionID string) error {
	if err := requireIDs(permissionID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("permissions", permissionID), nil, nil, nil)
}
