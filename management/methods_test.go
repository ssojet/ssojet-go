package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// IDs with characters that must be escaped: none may change the path.
const (
	tID   = "ten/1?x=y"
	uID   = "usr#2"
	rID   = "role 3"
	pID   = "perm%4"
	dID   = "dir/../5"
	gID   = "grp?6"
	iID   = "inv&7"
	wID   = "wh/8"
	eID   = "evt;9"
	duID  = "du/10"
	token = "invite-token"
)

func esc(s string) string { return url.PathEscape(s) }

func bptr(b bool) *bool     { return &b }
func sptr(s string) *string { return &s }
func jsonEq(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(ja, &x)
	_ = json.Unmarshal(jb, &y)
	return reflect.DeepEqual(x, y)
}

type methodCase struct {
	name     string
	call     func(ctx context.Context, c *Client) (any, error)
	method   string
	path     string
	query    url.Values
	body     any // nil: no body expected
	response string
	check    func(t *testing.T, got any)
}

func methodCases() []methodCase {
	from := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return []methodCase{
		// Users
		{name: "Users.List", method: "GET", path: "/users",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Users.List(ctx, &ListUsersParams{ListParams: ListParams{Limit: 10, Cursor: "c1"}, Email: "a@b.co", Search: "ja", SearchField: "email"})
			},
			query:    url.Values{"limit": {"10"}, "cursor": {"c1"}, "email": {"a@b.co"}, "search": {"ja"}, "search_field": {"email"}},
			response: `{"users":[{"id":"u1","email":"a@b.co","is_active":true,"tenants":[{"tenant_id":"t1","status":"active","roles":[{"role_id":"r1","role_name":"admin"}]}]}],"next_cursor":"c2","limit":10}`,
			check: func(t *testing.T, got any) {
				p := got.(*Page[User])
				m, ok := p.Data[0].Membership("t1")
				if p.NextCursor != "c2" || !p.HasMore() || p.Data[0].Email != "a@b.co" || !ok || m.Roles[0].Name != "admin" {
					t.Fatalf("%+v", p)
				}
				if _, ok := p.Data[0].Membership("nope"); ok {
					t.Fatal("membership of an unknown tenant")
				}
			}},
		{name: "Users.List nil params", method: "GET", path: "/users",
			call:  func(ctx context.Context, c *Client) (any, error) { return c.Users.List(ctx, nil) },
			query: url.Values{}, response: `{"users":[]}`},
		{name: "Users.Get", method: "GET", path: "/users/" + esc(uID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Users.Get(ctx, uID) },
			response: `{"id":"u1","first_name":"Jane","user_metadata":{"plan":"pro"}}`,
			check: func(t *testing.T, got any) {
				if u := got.(*User); u.FirstName != "Jane" || u.Metadata["plan"] != "pro" {
					t.Fatalf("%+v", u)
				}
			}},
		{name: "Users.Create", method: "POST", path: "/users",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Users.Create(ctx, CreateUserParams{Email: "a@b.co", FirstName: "A", IsActive: bptr(true), Metadata: map[string]any{"k": "v"}})
			},
			body:     map[string]any{"email": "a@b.co", "first_name": "A", "is_active": true, "user_metadata": map[string]any{"k": "v"}},
			response: `{"id":"u1"}`},
		{name: "Users.Update", method: "PUT", path: "/users/" + esc(uID),
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Users.Update(ctx, uID, UpdateUserParams{LastName: sptr("Doe"), IsActive: bptr(false)})
			},
			body: map[string]any{"last_name": "Doe", "is_active": false}, response: `{"id":"u1"}`},
		{name: "Users.Delete", method: "DELETE", path: "/users/" + esc(uID),
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Users.Delete(ctx, uID) }},
		{name: "Users.Tenants", method: "GET", path: "/users/" + esc(uID) + "/tenants",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Users.Tenants(ctx, uID) },
			response: `{"tenants":[{"id":"t1","name":"acme","domains":["acme.com"],"roles":[{"role_id":"r1","role_name":"owner"}]}]}`,
			check: func(t *testing.T, got any) {
				if ts := got.([]UserTenant); len(ts) != 1 || ts[0].Roles[0].Name != "owner" {
					t.Fatalf("%+v", ts)
				}
			}},
		{name: "Users.Roles", method: "GET", path: "/users/" + esc(uID) + "/roles",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Users.Roles(ctx, uID) },
			response: `{"tenants":[]}`},
		{name: "Users.Permissions", method: "GET", path: "/users/" + esc(uID) + "/permissions",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Users.Permissions(ctx, uID) },
			response: `{"tenants":[{"id":"t1","roles":[{"role_id":"r1","permissions":["read"]}]}]}`,
			check: func(t *testing.T, got any) {
				if ts := got.([]UserTenant); ts[0].Roles[0].Permissions[0] != "read" {
					t.Fatalf("%+v", ts)
				}
			}},
		{name: "Users.AssignRoles", method: "PUT", path: "/users/" + esc(uID) + "/roles",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Users.AssignRoles(ctx, uID, tID, []string{"r1"})
			},
			body:     map[string]any{"tenant_id": tID, "role_ids": []string{"r1"}},
			response: `{"id":"u1"}`},

		// Tenants
		{name: "Tenants.List", method: "GET", path: "/tenants",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Tenants.List(ctx, &ListTenantsParams{ListParams: ListParams{Limit: 5}, Search: "ac", SearchField: "name"})
			},
			query:    url.Values{"limit": {"5"}, "search": {"ac"}, "search_field": {"name"}},
			response: `{"tenants":[{"id":"t1","name":"acme","domains":["acme.com"],"rules":{"allow_profiles_outside_tenant":true}}]}`,
			check: func(t *testing.T, got any) {
				if p := got.(*Page[Tenant]); p.HasMore() || !p.Data[0].Rules.AllowProfilesOutsideTenant {
					t.Fatalf("%+v", p)
				}
			}},
		{name: "Tenants.Get", method: "GET", path: "/tenants/" + esc(tID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Tenants.Get(ctx, tID) },
			response: `{"id":"t1","name":"acme"}`},
		{name: "Tenants.Create", method: "POST", path: "/tenants",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Tenants.Create(ctx, CreateTenantParams{Name: "acme", Domains: []string{"acme.com"}, DisplayName: "Acme", OwnerUserIDs: []string{"u1"}})
			},
			body:     map[string]any{"name": "acme", "domains": []string{"acme.com"}, "display_name": "Acme", "user_ids": []string{"u1"}},
			response: `{"id":"t1"}`},
		{name: "Tenants.Update", method: "PUT", path: "/tenants/" + esc(tID),
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Tenants.Update(ctx, tID, UpdateTenantParams{DisplayName: sptr("Acme Inc"), Rules: &TenantRules{}})
			},
			body:     map[string]any{"display_name": "Acme Inc", "rules": map[string]any{"allow_profiles_outside_tenant": false}},
			response: `{"id":"t1"}`},
		{name: "Tenants.Delete", method: "DELETE", path: "/tenants/" + esc(tID),
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Tenants.Delete(ctx, tID) }},

		// Members
		{name: "Members.List", method: "GET", path: "/tenants/" + esc(tID) + "/users/list",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Members.List(ctx, tID, &ListParams{Limit: 50})
			},
			query:    url.Values{"limit": {"50"}},
			response: `{"users":[{"id":"u1"}],"next_cursor":""}`},
		{name: "Members.Add", method: "POST", path: "/tenants/" + esc(tID) + "/users",
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Members.Add(ctx, tID, "u1", "u2") },
			body: map[string]any{"user_ids": []string{"u1", "u2"}}},
		{name: "Members.Remove", method: "DELETE", path: "/tenants/" + esc(tID) + "/users",
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Members.Remove(ctx, tID, "u1") },
			body: map[string]any{"user_ids": []string{"u1"}}},
		{name: "Members.Roles", method: "GET", path: "/tenants/" + esc(tID) + "/users/" + esc(uID) + "/roles",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Members.Roles(ctx, tID, uID) },
			response: `{"roles":[{"id":"r1","name":"admin","is_active":true}]}`,
			check: func(t *testing.T, got any) {
				if r := got.([]Role); r[0].Name != "admin" || !r[0].IsActive {
					t.Fatalf("%+v", r)
				}
			}},
		{name: "Members.AssignRoles", method: "POST", path: "/tenants/" + esc(tID) + "/users/" + esc(uID) + "/roles",
			call: func(ctx context.Context, c *Client) (any, error) {
				return nil, c.Members.AssignRoles(ctx, tID, uID, nil)
			},
			body: map[string]any{"tenant_id": tID, "role_ids": []string{}}},

		// Invitations
		{name: "Invitations.Invite", method: "POST", path: "/tenants/" + esc(tID) + "/invitations",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Invitations.Invite(ctx, tID, InviteParams{
					Invitee: Person{Email: "new@acme.com", FirstName: "New"}, Inviter: Person{Email: "boss@acme.com"},
					RoleIDs: []string{"r1"}, ExpiresIn: 48 * time.Hour,
				})
			},
			body: map[string]any{
				"invitee": map[string]any{"email": "new@acme.com", "first_name": "New"}, "inviter": map[string]any{"email": "boss@acme.com"},
				"role_ids": []string{"r1"}, "expire_in_minutes": 2880, "send_invitation_email": true,
			},
			response: `{"invitation_id":"i1","tenant_id":"t1","invitation_url":"https://x/accept?token=s","send_invitation_email":true,"expires_at":"2026-01-01T00:00:00Z","invitee":{"email":"new@acme.com"}}`,
			check: func(t *testing.T, got any) {
				inv := got.(*CreatedInvitation)
				if inv.ID != "i1" || inv.URL == "" || !inv.EmailSent || inv.ExpiresAt == nil || inv.Invitee.Email != "new@acme.com" {
					t.Fatalf("%+v", inv)
				}
			}},
		{name: "Invitations.Invite without email", method: "POST", path: "/tenants/" + esc(tID) + "/invitations",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Invitations.Invite(ctx, tID, InviteParams{Invitee: Person{Email: "a@b.co"}, Inviter: Person{Email: "c@d.co"}, RoleIDs: []string{"r1"}, SuppressEmail: true})
			},
			body:     map[string]any{"invitee": map[string]any{"email": "a@b.co"}, "inviter": map[string]any{"email": "c@d.co"}, "role_ids": []string{"r1"}, "send_invitation_email": false},
			response: `{}`},
		{name: "Invitations.List", method: "GET", path: "/tenants/" + esc(tID) + "/invitations",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Invitations.List(ctx, tID, nil) },
			query:    url.Values{"status": {"pending"}},
			response: `{"invitation":[{"id":"i1","email":"a@b.co","status":"pending","roles":[{"role_id":"r1","role_name":"member"}]}],"next_cursor":"n"}`,
			check: func(t *testing.T, got any) {
				if p := got.(*Page[Invitation]); p.Data[0].Roles[0].Name != "member" || p.NextCursor != "n" {
					t.Fatalf("%+v", p)
				}
			}},
		{name: "Invitations.List status", method: "GET", path: "/tenants/" + esc(tID) + "/invitations",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Invitations.List(ctx, tID, &ListInvitationsParams{Status: "accepted", ListParams: ListParams{Cursor: "x"}})
			},
			query:    url.Values{"status": {"accepted"}, "cursor": {"x"}},
			response: `{"invitations":[{"id":"i2"}]}`,
			check: func(t *testing.T, got any) {
				if p := got.(*Page[Invitation]); len(p.Data) != 1 || p.Data[0].ID != "i2" {
					t.Fatalf("%+v", p)
				}
			}},
		{name: "Invitations.Resend", method: "POST", path: "/tenants/" + esc(tID) + "/invitations/resend",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Invitations.Resend(ctx, tID, iID) },
			body:     map[string]any{"invitation_id": iID},
			response: `{"invitation_id":"i1"}`},
		{name: "Invitations.Revoke", method: "DELETE", path: "/tenants/" + esc(tID) + "/invitations",
			call:  func(ctx context.Context, c *Client) (any, error) { return nil, c.Invitations.Revoke(ctx, tID, iID) },
			query: url.Values{"invitation_id": {iID}}},
		{name: "Invitations.Accept", method: "POST", path: "/tenants/" + esc(tID) + "/invitations/accept",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Invitations.Accept(ctx, tID, iID, token) },
			body:     map[string]any{"invitation_id": iID, "invitation_token": token},
			response: `{"accepted":true,"tenant_name":"acme","login_url":"https://x/login"}`,
			check: func(t *testing.T, got any) {
				if a := got.(*AcceptedInvitation); !a.Accepted || a.TenantName != "acme" {
					t.Fatalf("%+v", a)
				}
			}},

		// Roles
		{name: "Roles.List", method: "GET", path: "/roles",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Roles.List(ctx, &ListParams{Limit: 50, Cursor: "c"})
			},
			query:    url.Values{"limit": {"50"}, "cursor": {"c"}},
			response: `{"roles":[{"id":"r1","name":"admin","permission_ids":["p1"]}]}`},
		{name: "Roles.Get", method: "GET", path: "/roles/" + esc(rID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Roles.Get(ctx, rID) },
			response: `{"id":"r1"}`},
		{name: "Roles.Create", method: "POST", path: "/roles",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Roles.Create(ctx, CreateRoleParams{Name: "editor", Description: "Edits", PermissionIDs: []string{"p1"}})
			},
			body:     map[string]any{"name": "editor", "description": "Edits", "is_active": true, "permission_ids": []string{"p1"}},
			response: `{"id":"r1"}`},
		{name: "Roles.Create inactive", method: "POST", path: "/roles",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Roles.Create(ctx, CreateRoleParams{Name: "x", Inactive: true})
			},
			body:     map[string]any{"name": "x", "is_active": false},
			response: `{"id":"r1"}`},
		{name: "Roles.Update", method: "PUT", path: "/roles/" + esc(rID),
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Roles.Update(ctx, rID, UpdateRoleParams{Description: sptr("new"), IsActive: bptr(true)})
			},
			body:     map[string]any{"id": rID, "description": "new", "is_active": true},
			response: `{"id":"r1"}`},
		{name: "Roles.Delete", method: "DELETE", path: "/roles/" + esc(rID),
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Roles.Delete(ctx, rID) }},
		{name: "Roles.AssignPermissions", method: "PUT", path: "/roles/assignpermission",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Roles.AssignPermissions(ctx, rID, []string{"p1", "p2"})
			},
			body:     map[string]any{"id": rID, "permission_ids": []string{"p1", "p2"}},
			response: `{"id":"r1","permission_ids":["p1","p2"]}`},

		// Permissions
		{name: "Permissions.List", method: "GET", path: "/permissions",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Permissions.List(ctx, nil) },
			query:    url.Values{},
			response: `{"permissions":[{"id":"p1","name":"read"}]}`},
		{name: "Permissions.Get", method: "GET", path: "/permissions/" + esc(pID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Permissions.Get(ctx, pID) },
			response: `{"id":"p1"}`},
		{name: "Permissions.Create", method: "POST", path: "/permissions",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Permissions.Create(ctx, CreatePermissionParams{Name: "read", Description: "Read", IsDefault: true})
			},
			body:     map[string]any{"name": "read", "description": "Read", "is_active": true, "is_default": true},
			response: `{"id":"p1"}`},
		{name: "Permissions.Update", method: "PUT", path: "/permissions/" + esc(pID),
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Permissions.Update(ctx, pID, UpdatePermissionParams{Name: sptr("write")})
			},
			body: map[string]any{"name": "write"}, response: `{"id":"p1"}`},
		{name: "Permissions.Delete", method: "DELETE", path: "/permissions/" + esc(pID),
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Permissions.Delete(ctx, pID) }},

		// Directories
		{name: "Directories.List", method: "GET", path: "/tenants/" + esc(tID) + "/directories",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Directories.List(ctx, tID, nil) },
			response: `{"directories":[{"id":"d1","provider":"okta","scim_tokens":[{"token":"SECRET"}]}]}`,
			check: func(t *testing.T, got any) {
				b, _ := json.Marshal(got)
				if strings.Contains(string(b), "SECRET") {
					t.Fatal("SCIM token exposed")
				}
			}},
		{name: "Directories.Get", method: "GET", path: "/tenants/" + esc(tID) + "/directories/" + esc(dID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Directories.Get(ctx, tID, dID) },
			response: `{"id":"d1","default_role":{"role_id":"r1"}}`},
		{name: "Directories.ListUsers", method: "GET", path: "/tenants/" + esc(tID) + "/directories/" + esc(dID) + "/users",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Directories.ListUsers(ctx, tID, dID, &ListParams{Limit: 2})
			},
			query:    url.Values{"limit": {"2"}},
			response: `{"users":[{"id":"du1","userName":"jane","active":true,"name":{"givenName":"Jane"},"emails":[{"value":"j@x.co","primary":true}]}]}`,
			check: func(t *testing.T, got any) {
				u := got.(*Page[DirectoryUser]).Data[0]
				if u.UserName != "jane" || u.Name.GivenName != "Jane" || !u.Emails[0].Primary {
					t.Fatalf("%+v", u)
				}
			}},
		{name: "Directories.GetUser", method: "GET", path: "/tenants/" + esc(tID) + "/directories/" + esc(dID) + "/users/" + esc(duID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Directories.GetUser(ctx, tID, dID, duID) },
			response: `{"id":"du1"}`},
		{name: "Directories.ListGroups", method: "GET", path: "/tenants/" + esc(tID) + "/directories/" + esc(dID) + "/groups",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Directories.ListGroups(ctx, tID, dID, nil) },
			response: `{"groups":[{"id":"g1","displayName":"Eng","members":[{"value":"du1"}]}]}`},
		{name: "Directories.GetGroup", method: "GET", path: "/tenants/" + esc(tID) + "/directories/" + esc(dID) + "/groups/" + esc(gID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Directories.GetGroup(ctx, tID, dID, gID) },
			response: `{"id":"g1"}`},

		// Admin portal
		{name: "AdminPortal.CreateSession", method: "POST", path: "/tenants/" + esc(tID) + "/admin-session",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.AdminPortal.CreateSession(ctx, tID, "2h") },
			body:     map[string]any{"duration": "2h"},
			response: `{"admin_sso_portal_url":"https://portal/x","admin_session_token":"pt","expiry_time":"2026-01-01T00:00:00Z"}`,
			check: func(t *testing.T, got any) {
				if s := got.(*PortalSession); s.URL != "https://portal/x" || s.Token != "pt" || s.ExpiresAt == nil {
					t.Fatalf("%+v", s)
				}
			}},
		{name: "AdminPortal.CreateSession default", method: "POST", path: "/tenants/" + esc(tID) + "/admin-session",
			call: func(ctx context.Context, c *Client) (any, error) { return c.AdminPortal.CreateSession(ctx, tID, "") },
			body: map[string]any{}, response: `{}`},
		{name: "AdminPortal.GetSession", method: "GET", path: "/tenants/" + esc(tID) + "/admin-session",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.AdminPortal.GetSession(ctx, tID) },
			response: `{}`},
		{name: "AdminPortal.RevokeSession", method: "DELETE", path: "/tenants/" + esc(tID) + "/admin-session",
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.AdminPortal.RevokeSession(ctx, tID) }},
		{name: "AdminPortal.GenerateLink", method: "GET", path: "/tenants/" + esc(tID) + "/portal/generate_link",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.AdminPortal.GenerateLink(ctx, tID) },
			response: `{"admin_sso_portal_url":"https://portal/y"}`},

		// Webhooks
		{name: "Webhooks.List", method: "GET", path: "/project/webhooks",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Webhooks.List(ctx) },
			response: `{"webhooks":[{"id":"w1","url":"https://hook","events":["user.created"],"is_active":true}]}`},
		{name: "Webhooks.Create", method: "POST", path: "/project/webhooks",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Webhooks.Create(ctx, CreateWebhookParams{URL: "https://hook", Events: []string{"user.created"}, Secret: "s3"})
			},
			body:     map[string]any{"url": "https://hook", "events": []string{"user.created"}, "is_active": true, "secret_key": "s3"},
			response: `{"id":"w1","secret":"whsec"}`},
		{name: "Webhooks.Create disabled", method: "POST", path: "/project/webhooks",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Webhooks.Create(ctx, CreateWebhookParams{URL: "https://hook", Disabled: true})
			},
			body: map[string]any{"url": "https://hook", "events": []string{}, "is_active": false}, response: `{}`},
		{name: "Webhooks.Update", method: "PUT", path: "/project/webhooks/" + esc(wID),
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Webhooks.Update(ctx, wID, UpdateWebhookParams{URL: "https://hook2", Events: []string{"user.deleted"}, Status: "inactive"})
			},
			body:     map[string]any{"url": "https://hook2", "events": []string{"user.deleted"}, "status": "inactive"},
			response: `{"id":"w1"}`},
		{name: "Webhooks.Delete", method: "DELETE", path: "/project/webhooks/" + esc(wID),
			call: func(ctx context.Context, c *Client) (any, error) { return nil, c.Webhooks.Delete(ctx, wID) }},
		{name: "Webhooks.Test", method: "POST", path: "/project/webhooks/" + esc(wID) + "/test",
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Webhooks.Test(ctx, wID, "user.created") },
			body:     map[string]any{"event": "user.created"},
			response: `{"success":true,"event":"user.created","status_code":204,"duration_ms":12}`,
			check: func(t *testing.T, got any) {
				if r := got.(*WebhookTestResult); !r.Success || r.StatusCode != 204 {
					t.Fatalf("%+v", r)
				}
			}},

		// Events
		{name: "Events.List", method: "GET", path: "/events",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.Events.List(ctx, &ListEventsParams{
					ListParams: ListParams{Limit: 100}, Names: []string{"user.created", "user.deleted"}, TenantID: "t1", UserID: "u1",
					Status: "success", Email: "a@b.co", SessionID: "s1", Search: "x", From: from, To: from.Add(time.Hour),
				})
			},
			query: url.Values{
				"limit": {"100"}, "event": {"user.created", "user.deleted"}, "tenant_id": {"t1"}, "user_id": {"u1"}, "status": {"success"},
				"email": {"a@b.co"}, "session_id": {"s1"}, "search": {"x"}, "from": {"2026-01-02T03:04:05Z"}, "to": {"2026-01-02T04:04:05Z"},
			},
			response: `{"events":[{"id":"e1","name":"user.created","data":{"k":1},"context":{"ip_address":"1.2.3.4"}}],"next_cursor":"n"}`,
			check: func(t *testing.T, got any) {
				if p := got.(*Page[Event]); p.Data[0].Context.IPAddress != "1.2.3.4" || p.NextCursor != "n" {
					t.Fatalf("%+v", p)
				}
			}},
		{name: "Events.Get", method: "GET", path: "/events/" + esc(eID),
			call:     func(ctx context.Context, c *Client) (any, error) { return c.Events.Get(ctx, eID) },
			response: `{"id":"e1"}`},
	}
}

func TestEveryMethodRequest(t *testing.T) {
	for _, tc := range methodCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			resp := tc.response
			if resp == "" {
				resp = `{"is_deleted":true}`
			}
			f.handler = respond(http.StatusOK, resp, "Content-Type", "application/json")
			c := f.client(t)
			got, err := tc.call(context.Background(), c)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			r := f.last()
			if r.Method != tc.method || r.Path != tc.path {
				t.Fatalf("request %s %s, want %s %s", r.Method, r.Path, tc.method, tc.path)
			}
			if r.Auth != "Bearer tok-1" || !strings.HasPrefix(r.UserAgent, "ssojet-go/") {
				t.Errorf("headers: auth=%q ua=%q", r.Auth, r.UserAgent)
			}
			if got := r.Query["client_id"]; len(got) != 1 || got[0] != testClientID {
				t.Errorf("client_id query = %v", got)
			}
			if tc.query != nil {
				q := url.Values(r.Query)
				q.Del("client_id")
				if !reflect.DeepEqual(map[string][]string(q), map[string][]string(tc.query)) {
					t.Errorf("query = %v, want %v", q, tc.query)
				}
			}
			if tc.body == nil {
				if r.Body != nil || r.ContentType != "" {
					t.Errorf("unexpected body %v", r.Body)
				}
			} else {
				if r.ContentType != "application/json" {
					t.Errorf("Content-Type %q", r.ContentType)
				}
				if !jsonEq(r.Body, tc.body) {
					b1, _ := json.Marshal(r.Body)
					b2, _ := json.Marshal(tc.body)
					t.Errorf("body\n got %s\nwant %s", b1, b2)
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}

func TestMissingIDsMakeNoRequest(t *testing.T) {
	f := newFakeAPI(t)
	c := f.client(t)
	ctx := context.Background()
	calls := []func() error{
		func() error { _, err := c.Users.Get(ctx, ""); return err },
		func() error { _, err := c.Users.Update(ctx, " ", UpdateUserParams{}); return err },
		func() error { return c.Users.Delete(ctx, "") },
		func() error { _, err := c.Users.Tenants(ctx, ""); return err },
		func() error { _, err := c.Users.AssignRoles(ctx, "u", "", nil); return err },
		func() error { _, err := c.Tenants.Get(ctx, ""); return err },
		func() error { _, err := c.Tenants.Update(ctx, "", UpdateTenantParams{}); return err },
		func() error { return c.Tenants.Delete(ctx, "") },
		func() error { _, err := c.Members.List(ctx, "", nil); return err },
		func() error { return c.Members.Add(ctx, "") },
		func() error { return c.Members.Remove(ctx, "") },
		func() error { _, err := c.Members.Roles(ctx, "t", ""); return err },
		func() error { return c.Members.AssignRoles(ctx, "", "u", nil) },
		func() error { _, err := c.Invitations.Invite(ctx, "", InviteParams{}); return err },
		func() error { _, err := c.Invitations.List(ctx, "", nil); return err },
		func() error { _, err := c.Invitations.Resend(ctx, "t", ""); return err },
		func() error { return c.Invitations.Revoke(ctx, "t", "") },
		func() error { _, err := c.Invitations.Accept(ctx, "t", "i", ""); return err },
		func() error { _, err := c.Roles.Get(ctx, ""); return err },
		func() error { _, err := c.Roles.Update(ctx, "", UpdateRoleParams{}); return err },
		func() error { return c.Roles.Delete(ctx, "") },
		func() error { _, err := c.Roles.AssignPermissions(ctx, "", nil); return err },
		func() error { _, err := c.Permissions.Get(ctx, ""); return err },
		func() error { _, err := c.Permissions.Update(ctx, "", UpdatePermissionParams{}); return err },
		func() error { return c.Permissions.Delete(ctx, "") },
		func() error { _, err := c.Directories.List(ctx, "", nil); return err },
		func() error { _, err := c.Directories.Get(ctx, "t", ""); return err },
		func() error { _, err := c.Directories.ListUsers(ctx, "t", "", nil); return err },
		func() error { _, err := c.Directories.GetUser(ctx, "t", "d", ""); return err },
		func() error { _, err := c.Directories.ListGroups(ctx, "", "d", nil); return err },
		func() error { _, err := c.Directories.GetGroup(ctx, "t", "d", ""); return err },
		func() error { _, err := c.AdminPortal.CreateSession(ctx, "", ""); return err },
		func() error { _, err := c.AdminPortal.GetSession(ctx, ""); return err },
		func() error { return c.AdminPortal.RevokeSession(ctx, "") },
		func() error { _, err := c.AdminPortal.GenerateLink(ctx, ""); return err },
		func() error { _, err := c.Webhooks.Update(ctx, "", UpdateWebhookParams{}); return err },
		func() error { return c.Webhooks.Delete(ctx, "") },
		func() error { _, err := c.Webhooks.Test(ctx, "", ""); return err },
		func() error { _, err := c.Events.Get(ctx, ""); return err },
	}
	for i, call := range calls {
		if err := call(); !errors.Is(err, ErrMissingID) {
			t.Errorf("call %d: got %v", i, err)
		}
	}
	for _, id := range []string{".", ".."} {
		if _, err := c.Users.Get(ctx, id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("%q: got %v", id, err)
		}
	}
	// Argument checks that are not about IDs.
	if err := c.Members.Add(ctx, "t"); err == nil {
		t.Error("Add without users")
	}
	if err := c.Members.Remove(ctx, "t"); err == nil {
		t.Error("Remove without users")
	}
	if _, err := c.Tenants.Create(ctx, CreateTenantParams{Name: "x"}); err == nil {
		t.Error("tenant without domain")
	}
	if _, err := c.Invitations.Invite(ctx, "t", InviteParams{Invitee: Person{Email: "a@b.co"}}); err == nil {
		t.Error("invitation without inviter and roles")
	}
	if f.count() != 0 || f.tokenCalls.Load() != 0 {
		t.Fatalf("%d requests, %d token requests", f.count(), f.tokenCalls.Load())
	}
}
