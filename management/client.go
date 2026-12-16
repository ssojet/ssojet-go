// Package management is a client for the SSOJet Management API: users,
// tenants and their members, invitations, roles, permissions, directories,
// the admin portal, webhooks and events.
//
// The client authenticates with the client credentials of a machine-to-
// machine application. The access token is fetched on first use, cached,
// renewed shortly before it expires, and fetched once for any number of
// concurrent callers. Requests that SSOJet rate-limits (429) or that fail
// with a transient server error are retried with exponential backoff and
// jitter, honoring Retry-After.
//
// The client holds credentials that can act on every tenant of the
// environment: use it from server code only, and check that the signed-in
// user may perform an action before performing it on their behalf.
package management

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is the Management API of SSOJet's cloud.
const DefaultBaseURL = "https://api.ssojet.com/api/v1"

// Defaults for Config.
const (
	DefaultScope        = "sys_owner"
	DefaultMaxRetries   = 3
	DefaultMinRetryWait = 500 * time.Millisecond
	DefaultMaxRetryWait = 30 * time.Second
	defaultHTTPTimeout  = 30 * time.Second
)

// Config configures a Client.
type Config struct {
	// ClientID and ClientSecret of a machine-to-machine application.
	ClientID     string
	ClientSecret string

	// BaseURL of the Management API. Default DefaultBaseURL. Must be https
	// (http only for localhost and loopback addresses).
	BaseURL string

	// Scope requested with the token. Default DefaultScope; "read" gives a
	// read-only client.
	Scope string

	// HTTPClient sends every request. Default: a client with a 30s timeout.
	HTTPClient *http.Client

	// MaxRetries is how many times a retryable request is retried. Zero
	// means DefaultMaxRetries; a negative value disables retries.
	MaxRetries int
	// MinRetryWait and MaxRetryWait bound the backoff between retries, and
	// MaxRetryWait also caps a Retry-After the server asks for. Defaults
	// DefaultMinRetryWait and DefaultMaxRetryWait.
	MinRetryWait time.Duration
	MaxRetryWait time.Duration

	// UserAgent is prepended to the SDK's own User-Agent.
	UserAgent string
}

// String redacts the client secret so that a Config can be logged.
func (c Config) String() string {
	secret := ""
	if c.ClientSecret != "" {
		secret = "[REDACTED]"
	}
	return fmt.Sprintf("management.Config{ClientID:%q ClientSecret:%s BaseURL:%q Scope:%q}", c.ClientID, secret, c.BaseURL, c.Scope)
}

// GoString redacts the client secret for %#v.
func (c Config) GoString() string { return c.String() }

// Client is a Management API client. It is safe for concurrent use; create
// one and share it.
type Client struct {
	Users       *UsersService
	Tenants     *TenantsService
	Members     *MembersService
	Invitations *InvitationsService
	Roles       *RolesService
	Permissions *PermissionsService
	Directories *DirectoriesService
	AdminPortal *AdminPortalService
	Webhooks    *WebhooksService
	Events      *EventsService

	cfg       Config
	base      string
	http      *http.Client
	tokens    *tokenSource
	userAgent string
	sleep     func(time.Duration) <-chan time.Time
	now       func() time.Time
}

// New validates cfg and returns a Client. It makes no request.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("management: ClientID is required")
	}
	if cfg.ClientSecret == "" {
		return nil, errors.New("management: ClientSecret is required")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("management: BaseURL must be an absolute URL without query or credentials")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, errors.New("management: BaseURL must use https")
	}
	if cfg.Scope == "" {
		cfg.Scope = DefaultScope
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = DefaultMaxRetries
	} else if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MinRetryWait <= 0 {
		cfg.MinRetryWait = DefaultMinRetryWait
	}
	if cfg.MaxRetryWait <= 0 {
		cfg.MaxRetryWait = DefaultMaxRetryWait
	}
	if cfg.MaxRetryWait < cfg.MinRetryWait {
		cfg.MaxRetryWait = cfg.MinRetryWait
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}
	ua := "ssojet-go/" + version
	if cfg.UserAgent != "" {
		ua = cfg.UserAgent + " " + ua
	}
	c := &Client{
		cfg:       cfg,
		base:      strings.TrimRight(u.String(), "/"),
		http:      hc,
		userAgent: ua,
		sleep:     time.After,
		now:       time.Now,
	}
	c.tokens = &tokenSource{c: c}
	c.Users = &UsersService{c}
	c.Tenants = &TenantsService{c}
	c.Members = &MembersService{c}
	c.Invitations = &InvitationsService{c}
	c.Roles = &RolesService{c}
	c.Permissions = &PermissionsService{c}
	c.Directories = &DirectoriesService{c}
	c.AdminPortal = &AdminPortalService{c}
	c.Webhooks = &WebhooksService{c}
	c.Events = &EventsService{c}
	return c, nil
}

// version is reported in the User-Agent. Kept equal to ssojet.Version.
const version = "0.1.0"

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
