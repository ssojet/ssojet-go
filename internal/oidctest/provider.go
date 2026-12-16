// Package oidctest is an in-process OpenID Connect provider for tests. It
// signs ID tokens with RSA keys it generates itself and never touches the
// network beyond its own httptest server.
package oidctest

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Key is one RSA signing key with its key ID.
type Key struct {
	ID      string
	Private *rsa.PrivateKey
}

// NewKey generates a 2048-bit RSA key.
func NewKey(t testing.TB, id string) *Key {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{ID: id, Private: k}
}

type grant struct {
	clientID, redirectURI, nonce, challenge string
	used                                    bool
}

// Provider is a mock OIDC provider.
type Provider struct {
	Server       *httptest.Server
	ClientID     string
	ClientSecret string

	mu sync.Mutex
	// Keys published in the JWKS; the first one signs.
	keys []*Key
	// IDTokenClaims, when set, edits the claims of every ID token minted by
	// the token endpoint.
	IDTokenClaims func(map[string]any)
	// EndSession makes discovery advertise an end_session_endpoint.
	EndSession bool
	// OmitIDToken drops id_token from token responses.
	OmitIDToken bool
	// TokenStatus, when non-zero, makes the token endpoint fail with it.
	TokenStatus int
	// RotateRefreshTokens issues a new refresh token on every refresh.
	RotateRefreshTokens bool
	// RefreshSubject overrides the sub of ID tokens returned on refresh.
	RefreshSubject string
	// AuthMethods overrides token_endpoint_auth_methods_supported.
	AuthMethods []string

	grants       map[string]*grant
	refresh      map[string]string // refresh token -> subject
	Subject      string
	JWKSRequests int
	// LastAuthStyle is how the client authenticated at the token endpoint:
	// "basic" or "post".
	LastAuthStyle string
	TokenRequests int
}

// New starts a provider; it is closed when the test ends.
func New(t testing.TB) *Provider {
	t.Helper()
	p := &Provider{
		ClientID:     "client_123",
		ClientSecret: "secret_456",
		keys:         []*Key{NewKey(t, "key-1")},
		grants:       map[string]*grant{},
		refresh:      map[string]string{},
		Subject:      "65a1b2c3d4e5f60718293a4b",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	mux.HandleFunc("/userinfo", p.userinfo)
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Server.Close)
	return p
}

// Issuer is the provider's issuer, with a trailing slash as SSOJet uses.
func (p *Provider) Issuer() string { return p.Server.URL + "/" }

// SetKeys replaces the published keys; the first one signs from now on.
func (p *Provider) SetKeys(keys ...*Key) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = keys
}

// SigningKey is the key that currently signs.
func (p *Provider) SigningKey() *Key {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keys[0]
}

// Claims returns a valid set of ID token claims for nonce.
func (p *Provider) Claims(nonce string) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss":            p.Issuer(),
		"sub":            p.Subject,
		"aud":            p.ClientID,
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Unix(),
		"email":          "jane@example.com",
		"email_verified": true,
		"name":           "Jane Doe",
	}
	if nonce != "" {
		c["nonce"] = nonce
	}
	return c
}

// Sign signs claims with the current key (RS256).
func (p *Provider) Sign(claims map[string]any) string {
	return SignRS256(p.SigningKey(), claims)
}

// SignRS256 signs claims with key.
func SignRS256(key *Key, claims map[string]any) string {
	signing := encodeSegment(map[string]any{"alg": "RS256", "typ": "JWT", "kid": key.ID}) + "." + encodeSegment(claims)
	h := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key.Private, crypto.SHA256, h[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// SignNone returns an unsigned token (alg "none").
func SignNone(claims map[string]any) string {
	return encodeSegment(map[string]any{"alg": "none", "typ": "JWT"}) + "." + encodeSegment(claims) + "."
}

// SignHS256 returns a token MACed with secret, the classic algorithm
// confusion attack when secret is the client secret or a public key.
func SignHS256(secret []byte, kid string, claims map[string]any) string {
	signing := encodeSegment(map[string]any{"alg": "HS256", "typ": "JWT", "kid": kid}) + "." + encodeSegment(claims)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func encodeSegment(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	base := p.Server.URL
	doc := map[string]any{
		"issuer":                                p.Issuer(),
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"jwks_uri":                              base + "/jwks",
		"userinfo_endpoint":                     base + "/userinfo",
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	p.mu.Lock()
	if p.AuthMethods != nil {
		doc["token_endpoint_auth_methods_supported"] = p.AuthMethods
	}

	if p.EndSession {
		doc["end_session_endpoint"] = base + "/logout"
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, doc)
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.JWKSRequests++
	keys := make([]map[string]any, 0, len(p.keys))
	for _, k := range p.keys {
		pub := k.Private.PublicKey
		keys = append(keys, map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": k.ID,
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// authorize signs the user in at once and redirects back with a code.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != p.ClientID ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("state") == "" || q.Get("nonce") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	code := randomString()
	p.mu.Lock()
	p.grants[code] = &grant{
		clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"),
		nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
	}
	p.mu.Unlock()
	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Provider) clientAuth(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	p.LastAuthStyle = "post"
	if ok {
		p.LastAuthStyle = "basic"
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	return id == p.ClientID && secret == p.ClientSecret
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.TokenRequests++
	if p.TokenStatus != 0 {
		writeJSON(w, p.TokenStatus, map[string]string{"error": "server_error", "error_description": "token endpoint unavailable"})
		return
	}
	if !p.clientAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g := p.grants[r.PostForm.Get("code")]
		if g == nil || g.used || g.redirectURI != r.PostForm.Get("redirect_uri") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "unknown code"})
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
			return
		}
		g.used = true
		rt := randomString()
		p.refresh[rt] = p.Subject
		claims := p.Claims(g.nonce)
		if p.IDTokenClaims != nil {
			p.IDTokenClaims(claims)
		}
		resp := map[string]any{
			"access_token": "at_" + randomString(), "token_type": "Bearer", "expires_in": 3600,
			"refresh_token": rt,
		}
		if !p.OmitIDToken {
			resp["id_token"] = SignRS256(p.keys[0], claims)
		}
		writeJSON(w, http.StatusOK, resp)
	case "refresh_token":
		sub, ok := p.refresh[r.PostForm.Get("refresh_token")]
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "refresh token revoked"})
			return
		}
		claims := p.Claims("")
		claims["sub"] = sub
		if p.RefreshSubject != "" {
			claims["sub"] = p.RefreshSubject
		}
		resp := map[string]any{
			"access_token": "at_" + randomString(), "token_type": "Bearer", "expires_in": 3600,
			"id_token": SignRS256(p.keys[0], claims),
		}
		if p.RotateRefreshTokens {
			delete(p.refresh, r.PostForm.Get("refresh_token"))
			rt := randomString()
			p.refresh[rt] = sub
			resp["refresh_token"] = rt
		}
		writeJSON(w, http.StatusOK, resp)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer at_") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub": p.Subject, "email": "jane@example.com", "email_verified": true, "tenants": []string{"acme"},
	})
}

func randomString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
