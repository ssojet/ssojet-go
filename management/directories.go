package management

import (
	"context"
	"net/http"
)

// Directory is a SCIM directory connected to a tenant. Its SCIM bearer
// tokens are deliberately not exposed by this SDK.
type Directory struct {
	ID                string             `json:"id"`
	TenantID          string             `json:"tenant_id"`
	Name              string             `json:"name"`
	Description       string             `json:"description,omitempty"`
	Provider          string             `json:"provider"`
	Status            string             `json:"status"`
	TenantDomain      string             `json:"tenant_domain,omitempty"`
	SCIMBaseURL       string             `json:"scim_base_url,omitempty"`
	DefaultRole       *DirectoryRole     `json:"default_role,omitempty"`
	GroupRoleMappings []GroupRoleMapping `json:"group_role_mappings,omitempty"`
	AttributeMappings []AttributeMapping `json:"attribute_mappings,omitempty"`
	LastSyncTime      string             `json:"last_sync_time,omitempty"`
	CreatedAt         string             `json:"created_at,omitempty"`
	UpdatedAt         string             `json:"updated_at,omitempty"`
}

// DirectoryRole is a role assigned through a directory.
type DirectoryRole struct {
	Key      string `json:"key,omitempty"`
	RoleID   string `json:"role_id"`
	RoleName string `json:"role_name"`
}

// GroupRoleMapping maps a directory group to a role.
type GroupRoleMapping struct {
	GroupName string `json:"group_name"`
	RoleID    string `json:"role_id"`
}

// AttributeMapping maps a SCIM attribute to a profile attribute.
type AttributeMapping struct {
	SourceAttribute string `json:"source_attribute"`
	TargetAttribute string `json:"target_attribute"`
	Transformation  string `json:"transformation,omitempty"`
}

// MultiValued is a SCIM multi-valued attribute (emails, groups, members...).
type MultiValued struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// SCIMName is a SCIM user's name.
type SCIMName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	MiddleName string `json:"middleName,omitempty"`
}

// DirectoryUser is a user provisioned by a directory.
type DirectoryUser struct {
	ID            string          `json:"id"`
	DirectoryID   string          `json:"directory_id"`
	ExternalID    string          `json:"externalId,omitempty"`
	UserName      string          `json:"userName"`
	DisplayName   string          `json:"displayName,omitempty"`
	Name          *SCIMName       `json:"name,omitempty"`
	Title         string          `json:"title,omitempty"`
	Active        bool            `json:"active"`
	Emails        []MultiValued   `json:"emails,omitempty"`
	PhoneNumbers  []MultiValued   `json:"phoneNumbers,omitempty"`
	Groups        []MultiValued   `json:"groups,omitempty"`
	Roles         []DirectoryRole `json:"roles,omitempty"`
	Locale        string          `json:"locale,omitempty"`
	Timezone      string          `json:"timezone,omitempty"`
	UserType      string          `json:"userType,omitempty"`
	RawAttributes map[string]any  `json:"raw_attributes,omitempty"`
}

// DirectoryGroup is a group provisioned by a directory.
type DirectoryGroup struct {
	ID            string         `json:"id"`
	DirectoryID   string         `json:"directory_id"`
	TenantID      string         `json:"tenant_id"`
	ExternalID    string         `json:"externalId,omitempty"`
	DisplayName   string         `json:"displayName"`
	Members       []MultiValued  `json:"members,omitempty"`
	RawAttributes map[string]any `json:"raw_attributes,omitempty"`
}

// DirectoriesService reads directories and what they provisioned.
type DirectoriesService struct{ c *Client }

type directoryList struct {
	Directories []Directory `json:"directories"`
	NextCursor  string      `json:"next_cursor"`
}

type directoryUserList struct {
	Users      []DirectoryUser `json:"users"`
	NextCursor string          `json:"next_cursor"`
}

type directoryGroupList struct {
	Groups     []DirectoryGroup `json:"groups"`
	NextCursor string           `json:"next_cursor"`
}

// List returns one page of a tenant's directories.
func (s *DirectoriesService) List(ctx context.Context, tenantID string, params *ListParams) (*Page[Directory], error) {
	if err := requireIDs(tenantID); err != nil {
		return nil, err
	}
	var out directoryList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories"), params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[Directory]{Data: out.Directories, NextCursor: out.NextCursor}, nil
}

// Get returns a directory.
func (s *DirectoriesService) Get(ctx context.Context, tenantID, directoryID string) (*Directory, error) {
	if err := requireIDs(tenantID, directoryID); err != nil {
		return nil, err
	}
	var out Directory
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories", directoryID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListUsers returns one page of a directory's users.
func (s *DirectoriesService) ListUsers(ctx context.Context, tenantID, directoryID string, params *ListParams) (*Page[DirectoryUser], error) {
	if err := requireIDs(tenantID, directoryID); err != nil {
		return nil, err
	}
	var out directoryUserList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories", directoryID, "users"), params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[DirectoryUser]{Data: out.Users, NextCursor: out.NextCursor}, nil
}

// AllUsers iterates over every user of a directory.
func (s *DirectoriesService) AllUsers(ctx context.Context, tenantID, directoryID string, params *ListParams) *Iterator[DirectoryUser] {
	p := ListParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[DirectoryUser], error) {
		p.Cursor = cursor
		return s.ListUsers(ctx, tenantID, directoryID, &p)
	})
}

// GetUser returns a directory user.
func (s *DirectoriesService) GetUser(ctx context.Context, tenantID, directoryID, userID string) (*DirectoryUser, error) {
	if err := requireIDs(tenantID, directoryID, userID); err != nil {
		return nil, err
	}
	var out DirectoryUser
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories", directoryID, "users", userID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListGroups returns one page of a directory's groups.
func (s *DirectoriesService) ListGroups(ctx context.Context, tenantID, directoryID string, params *ListParams) (*Page[DirectoryGroup], error) {
	if err := requireIDs(tenantID, directoryID); err != nil {
		return nil, err
	}
	var out directoryGroupList
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories", directoryID, "groups"), params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[DirectoryGroup]{Data: out.Groups, NextCursor: out.NextCursor}, nil
}

// GetGroup returns a directory group.
func (s *DirectoriesService) GetGroup(ctx context.Context, tenantID, directoryID, groupID string) (*DirectoryGroup, error) {
	if err := requireIDs(tenantID, directoryID, groupID); err != nil {
		return nil, err
	}
	var out DirectoryGroup
	if err := s.c.do(ctx, http.MethodGet, path("tenants", tenantID, "directories", directoryID, "groups", groupID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
