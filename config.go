package ssojet

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultScopes are requested when Config.Scopes is empty.
var DefaultScopes = []string{"openid", "profile", "email", "offline_access"}

// Config configures a Client.
type Config struct {
	// Domain is your SSOJet domain, e.g. "acme.auth.ssojet.com". A scheme is
	// optional and must be https; http is accepted only for localhost and
	// loopback addresses, for tests and local development.
	Domain string

	// Issuer is the exact "iss" your ID tokens carry. Leave it empty for
	// almost every project: it defaults to "https://<Domain>/". Set it when
	// the project uses the /v1/ OIDC endpoints ("https://<Domain>/v1/":
	// discovery is then read under it) or a custom token issuer (any other
	// value: discovery is still read from the domain and only the tokens'
	// "iss" is compared with it).
	Issuer string

	// ClientID and ClientSecret identify your application in SSOJet.
	ClientID     string
	ClientSecret string

	// RedirectURL is the absolute callback URL registered for the
	// application, e.g. "https://app.example.com/auth/callback".
	RedirectURL string

	// Scopes requested at login. Default DefaultScopes. "openid" is always
	// included.
	Scopes []string

	// AuthParams are extra parameters sent with every authorization request
	// (for example "prompt" or "login_hint"). The parameters this package
	// sets itself (response_type, client_id, redirect_uri, scope, state,
	// nonce, code_challenge, code_challenge_method) cannot be overridden.
	AuthParams map[string]string

	// HTTPClient makes every request to SSOJet. Default: a client with a 15s
	// timeout.
	HTTPClient *http.Client

	// SigningAlgorithms are the ID token signature algorithms accepted.
	// Default RS256. Asymmetric algorithms only: "none" and HS256/384/512
	// are refused.
	SigningAlgorithms []string

	// JWKSCacheTTL is how long fetched signing keys are used before the key
	// set is fetched again. Default DefaultJWKSCacheTTL. A token signed with
	// a key not yet seen triggers a refetch at once, whatever this value.
	JWKSCacheTTL time.Duration

	// Now returns the current time for token expiry checks. Default
	// time.Now. Useful in tests.
	Now func() time.Time
}

// String redacts the client secret so that a Config can be logged.
func (c Config) String() string {
	secret := ""
	if c.ClientSecret != "" {
		secret = "[REDACTED]"
	}
	return fmt.Sprintf("ssojet.Config{Domain:%q Issuer:%q ClientID:%q ClientSecret:%s RedirectURL:%q Scopes:%v}",
		c.Domain, c.Issuer, c.ClientID, secret, c.RedirectURL, c.Scopes)
}

// GoString redacts the client secret for %#v.
func (c Config) GoString() string { return c.String() }

var reservedParams = map[string]bool{
	"response_type":         true,
	"client_id":             true,
	"redirect_uri":          true,
	"scope":                 true,
	"state":                 true,
	"nonce":                 true,
	"code_challenge":        true,
	"code_challenge_method": true,
}

var asymmetricAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

const defaultHTTPTimeout = 15 * time.Second

type resolved struct {
	issuer          string // the "iss" ID tokens must carry
	discoveryIssuer string // the issuer the discovery document must declare
	scopes          []string
	algs            []string
	httpClient      *http.Client
	authParams      map[string]string
	redirectURL     *url.URL
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidConfig}, args...)...)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c Config) resolve() (*resolved, error) {
	if strings.TrimSpace(c.ClientID) == "" {
		return nil, invalid("ClientID is required")
	}
	if c.ClientSecret == "" {
		return nil, invalid("ClientSecret is required")
	}
	root, host, err := rootURL(c.Domain)
	if err != nil {
		return nil, err
	}
	r := &resolved{issuer: root, discoveryIssuer: root}

	if c.Issuer != "" {
		iss := strings.TrimSpace(c.Issuer)
		u, perr := url.Parse(iss)
		if perr == nil && u.Host == host {
			if u.RawQuery != "" || u.Fragment != "" {
				return nil, invalid("Issuer must not contain a query or fragment")
			}
			if u.Scheme+"://"+u.Host+"/" != root {
				return nil, invalid("Issuer on the SSOJet domain must use the domain's scheme")
			}
			withSlash := u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/") + "/"
			r.issuer, r.discoveryIssuer = withSlash, withSlash
		} else {
			r.issuer = iss
		}
	}

	if c.RedirectURL == "" {
		return nil, invalid("RedirectURL is required")
	}
	ru, err := url.Parse(c.RedirectURL)
	if err != nil || !ru.IsAbs() || ru.Host == "" || ru.Fragment != "" {
		return nil, invalid("RedirectURL must be an absolute URL without a fragment")
	}
	if ru.Scheme != "https" && !(ru.Scheme == "http" && isLoopback(ru.Hostname())) {
		return nil, invalid("RedirectURL must use https (http only for localhost)")
	}
	r.redirectURL = ru

	scopes := c.Scopes
	if len(scopes) == 0 {
		scopes = DefaultScopes
	}
	hasOpenID := false
	for _, s := range scopes {
		if s == "openid" {
			hasOpenID = true
		}
	}
	r.scopes = append([]string(nil), scopes...)
	if !hasOpenID {
		r.scopes = append([]string{"openid"}, r.scopes...)
	}

	r.algs = c.SigningAlgorithms
	if len(r.algs) == 0 {
		r.algs = []string{"RS256"}
	}
	for _, a := range r.algs {
		if !asymmetricAlgs[a] {
			return nil, invalid("signing algorithm %q is not allowed", a)
		}
	}

	for k := range c.AuthParams {
		if reservedParams[k] {
			return nil, invalid("AuthParams may not set the reserved parameter %q", k)
		}
	}
	r.authParams = c.AuthParams

	r.httpClient = c.HTTPClient
	if r.httpClient == nil {
		r.httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return r, nil
}

// rootURL turns Domain into "scheme://host/".
func rootURL(domain string) (root, host string, err error) {
	d := strings.TrimSpace(domain)
	if d == "" {
		return "", "", invalid("Domain is required")
	}
	if !strings.Contains(d, "://") {
		d = "https://" + d
	}
	u, perr := url.Parse(d)
	if perr != nil || u.Host == "" {
		return "", "", invalid("Domain %q is not a host name", domain)
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", invalid("Domain must be a host name only, without a path")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", "", invalid("Domain must use https")
	}
	return u.Scheme + "://" + u.Host + "/", u.Host, nil
}
