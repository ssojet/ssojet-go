package ssojet

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Client signs users in with SSOJet. Create it with NewClient; it is safe
// for concurrent use.
type Client struct {
	cfg        *resolved
	clientID   string
	provider   *oidc.Provider
	verifier   *oidc.IDTokenVerifier
	oauth      oauth2.Config
	endSession string
}

type discoveryExtra struct {
	JWKSURI              string   `json:"jwks_uri"`
	EndSessionEndpoint   string   `json:"end_session_endpoint"`
	CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	TokenAuthMethods     []string `json:"token_endpoint_auth_methods_supported"`
}

// NewClient validates cfg and reads the provider's discovery document. The
// context bounds the discovery request only.
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	r, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, r.httpClient), r.discoveryIssuer)
	if err != nil {
		return nil, fmt.Errorf("ssojet: discovery failed: %w", err)
	}
	var extra discoveryExtra
	if err := provider.Claims(&extra); err != nil {
		return nil, fmt.Errorf("ssojet: discovery document: %w", err)
	}
	if extra.JWKSURI == "" {
		return nil, errors.New("ssojet: discovery document has no jwks_uri")
	}
	if len(extra.CodeChallengeMethods) > 0 && !contains(extra.CodeChallengeMethods, "S256") {
		return nil, errors.New("ssojet: provider does not support PKCE S256")
	}

	ttl := cfg.JWKSCacheTTL
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	keySet := newExpiringKeySet(extra.JWKSURI, r.httpClient, ttl)
	verifier := oidc.NewVerifier(r.issuer, keySet, &oidc.Config{
		ClientID:             cfg.ClientID,
		SupportedSigningAlgs: r.algs,
		Now:                  cfg.Now,
	})

	// client_secret_post when offered: SSOJet reads HTTP Basic credentials
	// without the form-decoding RFC 6749 2.3.1 requires (and x/oauth2
	// applies), so a secret with reserved characters would fail in a header.
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if contains(extra.TokenAuthMethods, "client_secret_post") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}

	return &Client{
		cfg:      r,
		clientID: cfg.ClientID,
		provider: provider,
		verifier: verifier,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       r.scopes,
		},
		endSession: extra.EndSessionEndpoint,
	}, nil
}

// RedirectURL is the configured callback URL.
func (c *Client) RedirectURL() string { return c.oauth.RedirectURL }

// Issuer is the "iss" every ID token must carry.
func (c *Client) Issuer() string { return c.cfg.issuer }

// Transaction is the per-login secret state that must survive from the
// authorization request to the callback. Keep it server-side or in an
// encrypted, httpOnly cookie; never expose CodeVerifier or Nonce to scripts.
type Transaction struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
}

// AuthRequest is an authorization URL and the transaction it belongs to.
type AuthRequest struct {
	// URL to redirect the browser to.
	URL string
	Transaction
}

// AuthOption customizes one authorization request.
type AuthOption func(map[string]string)

// WithParam adds an authorization request parameter. Reserved parameters
// (see Config.AuthParams) make AuthCodeURL fail.
func WithParam(key, value string) AuthOption {
	return func(m map[string]string) { m[key] = value }
}

// WithLoginHint pre-fills the user's email address on the login page.
func WithLoginHint(email string) AuthOption { return WithParam("login_hint", email) }

// WithPrompt sets the OIDC "prompt" parameter, e.g. "login" to force
// re-authentication.
func WithPrompt(prompt string) AuthOption { return WithParam("prompt", prompt) }

// AuthCodeURL starts a login: it creates a fresh state, nonce and PKCE
// verifier and returns the authorization URL with the transaction to keep
// until the callback.
func (c *Client) AuthCodeURL(opts ...AuthOption) (*AuthRequest, error) {
	params := make(map[string]string, len(c.cfg.authParams)+len(opts))
	for k, v := range c.cfg.authParams {
		params[k] = v
	}
	for _, o := range opts {
		o(params)
	}
	for k := range params {
		if reservedParams[k] {
			return nil, invalid("the authorization parameter %q is reserved", k)
		}
	}
	tx := Transaction{
		State:        randomToken(),
		Nonce:        randomToken(),
		CodeVerifier: oauth2.GenerateVerifier(),
	}
	authOpts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(tx.CodeVerifier),
		oidc.Nonce(tx.Nonce),
	}
	for k, v := range params {
		authOpts = append(authOpts, oauth2.SetAuthURLParam(k, v))
	}
	return &AuthRequest{URL: c.oauth.AuthCodeURL(tx.State, authOpts...), Transaction: tx}, nil
}

// Tokens are the tokens of a completed login or refresh.
type Tokens struct {
	AccessToken  string
	TokenType    string
	RefreshToken string
	IDToken      string
	// Expiry of the access token; zero if the provider sent no expires_in.
	Expiry time.Time
	// Claims of the verified ID token; nil after a refresh that returned no
	// ID token.
	Claims *Claims
}

// String redacts the tokens so that a Tokens value can be logged.
func (t Tokens) String() string {
	sub := ""
	if t.Claims != nil {
		sub = t.Claims.Subject
	}
	return fmt.Sprintf("ssojet.Tokens{Subject:%q Expiry:%s AccessToken:[REDACTED] RefreshToken:%s IDToken:[REDACTED]}",
		sub, t.Expiry.Format(time.RFC3339), redacted(t.RefreshToken))
}

// GoString redacts the tokens for %#v.
func (t Tokens) GoString() string { return t.String() }

func redacted(s string) string {
	if s == "" {
		return `""`
	}
	return "[REDACTED]"
}

// Exchange completes a login. It checks that state is the transaction's
// state, exchanges code with the PKCE verifier, and verifies the ID token,
// including its nonce. state and code are the callback's query parameters;
// check the callback's "error" parameter first (see CallbackError).
func (c *Client) Exchange(ctx context.Context, tx Transaction, state, code string) (*Tokens, error) {
	if tx.State == "" || tx.Nonce == "" || tx.CodeVerifier == "" {
		return nil, fmt.Errorf("%w: incomplete transaction", ErrStateMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
		return nil, ErrStateMismatch
	}
	if code == "" {
		return nil, ErrMissingCode
	}
	tok, err := c.oauth.Exchange(c.httpContext(ctx), code, oauth2.VerifierOption(tx.CodeVerifier))
	if err != nil {
		return nil, tokenEndpointError("code exchange", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, ErrMissingIDToken
	}
	claims, err := c.verify(ctx, rawID, tx.Nonce, true)
	if err != nil {
		return nil, err
	}
	return tokensFrom(tok, rawID, claims), nil
}

// CallbackError returns the error a callback reports in its "error" and
// "error_description" query parameters, or nil when there is none.
func CallbackError(query url.Values) error {
	code := query.Get("error")
	if code == "" {
		return nil
	}
	return &OAuthError{Code: code, Description: query.Get("error_description")}
}

// VerifyIDToken verifies an ID token's signature, algorithm, issuer,
// audience and expiry. When nonce is not empty, the token's nonce must equal
// it.
func (c *Client) VerifyIDToken(ctx context.Context, rawIDToken, nonce string) (*Claims, error) {
	return c.verify(ctx, rawIDToken, nonce, nonce != "")
}

func (c *Client) verify(ctx context.Context, raw, nonce string, checkNonce bool) (*Claims, error) {
	idt, err := c.verifier.Verify(c.httpContext(ctx), raw)
	if err != nil {
		var expired *oidc.TokenExpiredError
		if errors.As(err, &expired) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidIDToken, ErrIDTokenExpired)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidIDToken, err)
	}
	var payload json.RawMessage
	if err := idt.Claims(&payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIDToken, err)
	}
	claims := new(Claims)
	if err := claims.UnmarshalJSON(payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIDToken, err)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: missing sub claim", ErrInvalidIDToken)
	}
	// OIDC Core 3.1.3.7: with several audiences, azp must be this client.
	if len(claims.Audience) > 1 || claims.AuthorizedParty != "" {
		if claims.AuthorizedParty != c.clientID {
			return nil, fmt.Errorf("%w: azp is not this client", ErrInvalidIDToken)
		}
	}
	if checkNonce && subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return nil, ErrNonceMismatch
	}
	return claims, nil
}

// Refresh uses a refresh token to get new tokens. A returned ID token is
// verified; if it names a different subject than expectedSubject (when not
// empty), ErrSubjectMismatch is returned. The returned RefreshToken is the
// new one when the provider rotates it, otherwise the one passed in.
func (c *Client) Refresh(ctx context.Context, refreshToken, expectedSubject string) (*Tokens, error) {
	if refreshToken == "" {
		return nil, ErrNoRefreshToken
	}
	src := c.oauth.TokenSource(c.httpContext(ctx), &oauth2.Token{
		RefreshToken: refreshToken,
		Expiry:       time.Unix(1, 0),
	})
	tok, err := src.Token()
	if err != nil {
		return nil, tokenEndpointError("refresh", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	var claims *Claims
	if rawID != "" {
		claims, err = c.verify(ctx, rawID, "", false)
		if err != nil {
			return nil, err
		}
		if expectedSubject != "" && claims.Subject != expectedSubject {
			return nil, ErrSubjectMismatch
		}
	}
	return tokensFrom(tok, rawID, claims), nil
}

// LogoutURL returns the provider's RP-initiated logout URL, or ok=false when
// the provider advertises no end_session_endpoint. In that case only the
// local session can be ended. postLogoutRedirectURL must be registered with
// SSOJet; idTokenHint is the user's last ID token (may be empty).
func (c *Client) LogoutURL(postLogoutRedirectURL, idTokenHint string) (logoutURL string, ok bool) {
	if c.endSession == "" {
		return "", false
	}
	u, err := url.Parse(c.endSession)
	if err != nil {
		return "", false
	}
	q := u.Query()
	q.Set("client_id", c.clientID)
	if postLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURL)
	}
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}

// UserInfo is the response of the userinfo endpoint.
type UserInfo struct {
	Subject       string
	Email         string
	EmailVerified bool
	Profile       string
	raw           json.RawMessage
}

// Decode unmarshals every userinfo claim into v.
func (u *UserInfo) Decode(v any) error { return json.Unmarshal(u.raw, v) }

// UserInfo calls the userinfo endpoint with an access token. When you also
// hold an ID token, check that the two subjects are equal.
func (c *Client) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	ui, err := c.provider.UserInfo(c.httpContext(ctx), oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: accessToken,
		TokenType:   "Bearer",
	}))
	if err != nil {
		return nil, fmt.Errorf("ssojet: userinfo: %w", err)
	}
	var raw json.RawMessage
	if err := ui.Claims(&raw); err != nil {
		return nil, fmt.Errorf("ssojet: userinfo: %w", err)
	}
	if ui.Subject == "" {
		return nil, errors.New("ssojet: userinfo response has no sub")
	}
	return &UserInfo{
		Subject:       ui.Subject,
		Email:         ui.Email,
		EmailVerified: ui.EmailVerified,
		Profile:       ui.Profile,
		raw:           raw,
	}, nil
}

func (c *Client) httpContext(ctx context.Context) context.Context {
	return context.WithValue(oidc.ClientContext(ctx, c.cfg.httpClient), oauth2.HTTPClient, c.cfg.httpClient)
}

func tokensFrom(tok *oauth2.Token, rawID string, claims *Claims) *Tokens {
	return &Tokens{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		RefreshToken: tok.RefreshToken,
		IDToken:      rawID,
		Expiry:       tok.Expiry,
		Claims:       claims,
	}
}

func tokenEndpointError(op string, err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		oe := &OAuthError{Code: re.ErrorCode, Description: re.ErrorDescription}
		if re.Response != nil {
			oe.StatusCode = re.Response.StatusCode
		}
		if oe.Code == "" {
			oe.Code = "token_error"
		}
		if oe.StatusCode == 0 {
			oe.StatusCode = http.StatusBadGateway
		}
		return oe
	}
	return fmt.Errorf("ssojet: %s: %w", op, err)
}

// randomToken returns 32 random bytes, base64url without padding.
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("ssojet: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
