package management

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// Tenant is an organization: a customer of yours, with its own users,
// connections and directories.
type Tenant struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	DisplayName  string         `json:"display_name,omitempty"`
	Domains      []string       `json:"domains"`
	ExternalID   string         `json:"external_id,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	Rules        *TenantRules   `json:"rules,omitempty"`
	DirectoryIDs []string       `json:"directories_ids,omitempty"`
}

// TenantRules are a tenant's sign-in rules.
type TenantRules struct {
	AllowProfilesOutsideTenant bool `json:"allow_profiles_outside_tenant"`
}

// ListTenantsParams filters and pages the tenant list.
type ListTenantsParams struct {
	ListParams
	Search      string
	SearchField string
}

// CreateTenantParams are the fields of a new tenant.
type CreateTenantParams struct {
	// Name is unique; SSOJet stores it lower-cased.
	Name string `json:"name"`
	// Domains: at least one email domain, e.g. "acme.com".
	Domains     []string       `json:"domains"`
	DisplayName string         `json:"display_name,omitempty"`
	ExternalID  string         `json:"external_id,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	Rules       *TenantRules   `json:"rules,omitempty"`
	// OwnerUserIDs are added as owners of the new tenant.
	OwnerUserIDs []string `json:"user_ids,omitempty"`
}

// UpdateTenantParams changes a tenant; nil fields are left unchanged.
type UpdateTenantParams struct {
	Name        *string        `json:"name,omitempty"`
	DisplayName *string        `json:"display_name,omitempty"`
	Domains     []string       `json:"domains,omitempty"`
	ExternalID  *string        `json:"external_id,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	Rules       *TenantRules   `json:"rules,omitempty"`
}

// TenantsService manages tenants.
type TenantsService struct{ c *Client }

type tenantList struct {
	Tenants    []Tenant `json:"tenants"`
	NextCursor string   `json:"next_cursor"`
}

// List returns one page of tenants, newest first.
func (s *TenantsService) List(ctx context.Context, params *ListTenantsParams) (*Page[Tenant], error) {
	q := url.Values{}
	if params != nil {
		q = params.ListParams.values()
		setIf(q, "search", params.Search)
		setIf(q, "search_field", params.SearchField)
	}
	var out tenantList
	if err := s.c.do(ctx, http.MethodGet, "/tenants", q, nil, &out); err != nil {
		return nil, err
	}
	return &Page[Tenant]{Data: out.Tenants, NextCursor: out.NextCursor}, nil
}

// All iterates over every tenant matching params.
func (s *TenantsService) All(ctx context.Context, params *ListTenantsParams) *Iterator[Tenant] {
	p := ListTenantsParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[Tenant], error) {
		p.Cursor = cursor
		return s.List(ctx, &p)
	})
}

// Get returns a tenant.
func (s *TenantsService) Get(ctx context.Context, tenantID string) (*Tenant, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out Tenant
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Create creates a tenant.
func (s *TenantsService) Create(ctx context.Context, params CreateTenantParams) (*Tenant, error) {
	if params.Name == "" || len(params.Domains) == 0 {
		return nil, errors.New("management: a tenant needs a name and at least one domain")
	}
	var out Tenant
	if err := s.c.do(ctx, http.MethodPost, "/tenants", nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update changes a tenant.
func (s *TenantsService) Update(ctx context.Context, tenantID string, params UpdateTenantParams) (*Tenant, error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out Tenant
	if err := s.c.do(ctx, http.MethodPut, path("tenants", tenantID), nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete deletes a tenant.
func (s *TenantsService) Delete(ctx context.Context, tenantID string) error {
	if err := requireIDs(tenantID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("tenants", tenantID), nil, nil, nil)
}
