package ssojet_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ssojet/ssojet-go"
	"github.com/ssojet/ssojet-go/internal/oidctest"
)

const redirectURL = "http://localhost:3000/auth/callback"

func newClient(t *testing.T, p *oidctest.Provider, mutate ...func(*ssojet.Config)) *ssojet.Client {
	t.Helper()
	cfg := ssojet.Config{
		Domain:       p.Server.URL,
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		RedirectURL:  redirectURL,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	c, err := ssojet.NewClient(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// login runs the authorization request against the mock provider and
// returns the transaction and the callback query.
func login(t *testing.T, c *ssojet.Client) (ssojet.Transaction, url.Values) {
	t.Helper()
	req, err := c.AuthCodeURL()
	if err != nil {
		t.Fatal(err)
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(req.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: status %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return req.Transaction, loc.Query()
}

func TestConfigValidation(t *testing.T) {
	base := ssojet.Config{Domain: "acme.auth.ssojet.com", ClientID: "id", ClientSecret: "s", RedirectURL: "https://app.example.com/cb"}
	cases := map[string]func(*ssojet.Config){
		"no domain":           func(c *ssojet.Config) { c.Domain = "" },
		"domain with path":    func(c *ssojet.Config) { c.Domain = "acme.auth.ssojet.com/x" },
		"http domain":         func(c *ssojet.Config) { c.Domain = "http://acme.auth.ssojet.com" },
		"no client id":        func(c *ssojet.Config) { c.ClientID = " " },
		"no secret":           func(c *ssojet.Config) { c.ClientSecret = "" },
		"no redirect":         func(c *ssojet.Config) { c.RedirectURL = "" },
		"relative redirect":   func(c *ssojet.Config) { c.RedirectURL = "/cb" },
		"http redirect":       func(c *ssojet.Config) { c.RedirectURL = "http://app.example.com/cb" },
		"alg none":            func(c *ssojet.Config) { c.SigningAlgorithms = []string{"none"} },
		"alg HS256":           func(c *ssojet.Config) { c.SigningAlgorithms = []string{"HS256"} },
		"reserved auth param": func(c *ssojet.Config) { c.AuthParams = map[string]string{"state": "x"} },
		"issuer with query":   func(c *ssojet.Config) { c.Issuer = "https://acme.auth.ssojet.com/v1/?a=b" },
		"issuer http":         func(c *ssojet.Config) { c.Issuer = "http://acme.auth.ssojet.com/v1/" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			_, err := ssojet.NewClient(context.Background(), cfg)
			if !errors.Is(err, ssojet.ErrInvalidConfig) {
				t.Fatalf("want ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestConfigStringRedactsSecret(t *testing.T) {
	cfg := ssojet.Config{ClientID: "id", ClientSecret: "super-secret-value"}
	for _, s := range []string{fmt.Sprint(cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg)} {
		if strings.Contains(s, "super-secret-value") {
			t.Fatalf("secret leaked: %s", s)
		}
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	p := oidctest.New(t)
	_, err := ssojet.NewClient(context.Background(), ssojet.Config{
		Domain: strings.Replace(p.Server.URL, "127.0.0.1", "localhost", 1), ClientID: "a", ClientSecret: "b", RedirectURL: redirectURL,
	})
	if err == nil {
		t.Fatal("want discovery issuer mismatch error")
	}
}

func TestAuthCodeURL(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p, func(cfg *ssojet.Config) { cfg.AuthParams = map[string]string{"organization": "acme"} })

	req, err := c.AuthCodeURL(ssojet.WithLoginHint("jane@example.com"), ssojet.WithPrompt("login"))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(req.URL)
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "client_id": p.ClientID, "redirect_uri": redirectURL,
		"state": req.State, "nonce": req.Nonce, "code_challenge_method": "S256",
		"login_hint": "jane@example.com", "prompt": "login", "organization": "acme",
		"scope": "openid profile email offline_access",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	sum := sha256.Sum256([]byte(req.CodeVerifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Error("code_challenge is not S256(code_verifier)")
	}
	if len(req.State) < 43 || len(req.Nonce) < 43 || len(req.CodeVerifier) < 43 {
		t.Error("state, nonce and verifier must carry at least 256 bits")
	}
	if strings.Contains(req.URL, req.CodeVerifier) {
		t.Error("code verifier must not be sent in the authorization URL")
	}

	other, _ := c.AuthCodeURL()
	if other.State == req.State || other.Nonce == req.Nonce || other.CodeVerifier == req.CodeVerifier {
		t.Error("each request needs fresh state, nonce and verifier")
	}

	if _, err := c.AuthCodeURL(ssojet.WithParam("nonce", "fixed")); !errors.Is(err, ssojet.ErrInvalidConfig) {
		t.Errorf("reserved parameter: got %v", err)
	}
}

func TestScopesAlwaysIncludeOpenID(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p, func(cfg *ssojet.Config) { cfg.Scopes = []string{"email"} })
	req, _ := c.AuthCodeURL()
	u, _ := url.Parse(req.URL)
	if got := u.Query().Get("scope"); got != "openid email" {
		t.Fatalf("scope = %q", got)
	}
}

func TestExchange(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p)
	tx, q := login(t, c)

	tok, err := c.Exchange(context.Background(), tx, q.Get("state"), q.Get("code"))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" || tok.IDToken == "" || tok.Expiry.IsZero() {
		t.Fatalf("incomplete tokens: %+v", tok)
	}
	cl := tok.Claims
	if cl.Subject != p.Subject || cl.Email != "jane@example.com" || !cl.EmailVerified || cl.Name != "Jane Doe" ||
		cl.Issuer != p.Issuer() || cl.Nonce != tx.Nonce || len(cl.Audience) != 1 || cl.Expiry.IsZero() {
		t.Fatalf("claims: %+v", cl)
	}
	if s := tok.String(); strings.Contains(s, tok.AccessToken) || strings.Contains(s, tok.RefreshToken) || strings.Contains(fmt.Sprintf("%#v", tok), tok.IDToken) {
		t.Fatal("Tokens.String leaks a token")
	}

	// The code is single use.
	if _, err := c.Exchange(context.Background(), tx, q.Get("state"), q.Get("code")); err == nil {
		t.Fatal("reused code accepted")
	} else {
		var oe *ssojet.OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.StatusCode != http.StatusBadRequest {
			t.Fatalf("want OAuthError invalid_grant, got %v", err)
		}
	}
}

func TestExchangeFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("state mismatch", func(t *testing.T) {
		p := oidctest.New(t)
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, "forged", q.Get("code")); !errors.Is(err, ssojet.ErrStateMismatch) {
			t.Fatalf("got %v", err)
		}
		if _, err := c.Exchange(ctx, tx, "", q.Get("code")); !errors.Is(err, ssojet.ErrStateMismatch) {
			t.Fatalf("empty state: got %v", err)
		}
		if _, err := c.Exchange(ctx, ssojet.Transaction{}, "", q.Get("code")); !errors.Is(err, ssojet.ErrStateMismatch) {
			t.Fatalf("empty transaction: got %v", err)
		}
		if p.TokenRequests != 0 {
			t.Fatal("state must be checked before any network call")
		}
	})
	t.Run("missing code", func(t *testing.T) {
		p := oidctest.New(t)
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, q.Get("state"), ""); !errors.Is(err, ssojet.ErrMissingCode) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong PKCE verifier", func(t *testing.T) {
		p := oidctest.New(t)
		c := newClient(t, p)
		tx, q := login(t, c)
		tx.CodeVerifier = strings.Repeat("a", 43)
		_, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code"))
		var oe *ssojet.OAuthError
		if !errors.As(err, &oe) || !strings.Contains(oe.Description, "PKCE") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nonce mismatch", func(t *testing.T) {
		p := oidctest.New(t)
		p.IDTokenClaims = func(c map[string]any) { c["nonce"] = "replayed" }
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code")); !errors.Is(err, ssojet.ErrNonceMismatch) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nonce missing", func(t *testing.T) {
		p := oidctest.New(t)
		p.IDTokenClaims = func(c map[string]any) { delete(c, "nonce") }
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code")); !errors.Is(err, ssojet.ErrNonceMismatch) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no id token", func(t *testing.T) {
		p := oidctest.New(t)
		p.OmitIDToken = true
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code")); !errors.Is(err, ssojet.ErrMissingIDToken) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("token endpoint down", func(t *testing.T) {
		p := oidctest.New(t)
		p.TokenStatus = http.StatusServiceUnavailable
		c := newClient(t, p)
		tx, q := login(t, c)
		_, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code"))
		var oe *ssojet.OAuthError
		if !errors.As(err, &oe) || oe.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("got %v", err)
		}
		if strings.Contains(err.Error(), p.ClientSecret) {
			t.Fatal("error leaks the client secret")
		}
	})
	t.Run("wrong client secret", func(t *testing.T) {
		p := oidctest.New(t)
		c := newClient(t, p, func(cfg *ssojet.Config) { cfg.ClientSecret = "wrong" })
		tx, q := login(t, c)
		_, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code"))
		var oe *ssojet.OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_client" {
			t.Fatalf("got %v", err)
		}
	})
}

func TestCallbackError(t *testing.T) {
	if ssojet.CallbackError(url.Values{"code": {"x"}}) != nil {
		t.Fatal("no error expected")
	}
	err := ssojet.CallbackError(url.Values{"error": {"access_denied"}, "error_description": {"user cancelled"}})
	var oe *ssojet.OAuthError
	if !errors.As(err, &oe) || oe.Code != "access_denied" || !strings.Contains(err.Error(), "user cancelled") {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyIDToken(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p)
	ctx := context.Background()
	const nonce = "n-123"

	valid := p.Sign(p.Claims(nonce))
	if cl, err := c.VerifyIDToken(ctx, valid, nonce); err != nil || cl.Subject != p.Subject {
		t.Fatalf("valid token: %v", err)
	}

	edit := func(f func(map[string]any)) string {
		cl := p.Claims(nonce)
		f(cl)
		return p.Sign(cl)
	}
	impostor := oidctest.NewKey(t, p.SigningKey().ID) // same kid, different key

	cases := []struct {
		name  string
		token string
		nonce string
		want  error
	}{
		{"bad signature", oidctest.SignRS256(impostor, p.Claims(nonce)), nonce, ssojet.ErrInvalidIDToken},
		{"tampered payload", tamper(valid), nonce, ssojet.ErrInvalidIDToken},
		{"wrong issuer", edit(func(c map[string]any) { c["iss"] = "https://evil.example.com/" }), nonce, ssojet.ErrInvalidIDToken},
		{"wrong audience", edit(func(c map[string]any) { c["aud"] = "other-client" }), nonce, ssojet.ErrInvalidIDToken},
		{"expired", edit(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }), nonce, ssojet.ErrIDTokenExpired},
		{"nonce mismatch", valid, "other", ssojet.ErrNonceMismatch},
		{"alg none", oidctest.SignNone(p.Claims(nonce)), nonce, ssojet.ErrInvalidIDToken},
		{"alg HS256 with client secret", oidctest.SignHS256([]byte(p.ClientSecret), p.SigningKey().ID, p.Claims(nonce)), nonce, ssojet.ErrInvalidIDToken},
		{"missing sub", edit(func(c map[string]any) { delete(c, "sub") }), nonce, ssojet.ErrInvalidIDToken},
		{"multiple audiences without azp", edit(func(c map[string]any) { c["aud"] = []string{p.ClientID, "other"} }), nonce, ssojet.ErrInvalidIDToken},
		{"azp of another client", edit(func(c map[string]any) { c["azp"] = "other" }), nonce, ssojet.ErrInvalidIDToken},
		{"not a JWT", "abc.def", nonce, ssojet.ErrInvalidIDToken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.VerifyIDToken(ctx, tc.token, tc.nonce)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}

	t.Run("multiple audiences with azp", func(t *testing.T) {
		tok := edit(func(c map[string]any) { c["aud"] = []string{p.ClientID, "other"}; c["azp"] = p.ClientID })
		if _, err := c.VerifyIDToken(ctx, tok, nonce); err != nil {
			t.Fatal(err)
		}
	})
}

func tamper(token string) string {
	parts := strings.Split(token, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var m map[string]any
	_ = json.Unmarshal(payload, &m)
	m["sub"] = "someone-else"
	b, _ := json.Marshal(m)
	parts[1] = base64.RawURLEncoding.EncodeToString(b)
	return strings.Join(parts, ".")
}

func TestKeyRotation(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p, func(cfg *ssojet.Config) { cfg.JWKSCacheTTL = 200 * time.Millisecond })
	ctx := context.Background()
	if _, err := c.VerifyIDToken(ctx, p.Sign(p.Claims("")), ""); err != nil {
		t.Fatal(err)
	}
	// The provider rotates to a new key the client has never seen.
	old := p.SigningKey()
	p.SetKeys(oidctest.NewKey(t, "key-2"), old)
	if _, err := c.VerifyIDToken(ctx, p.Sign(p.Claims("")), ""); err != nil {
		t.Fatalf("token signed with the rotated key: %v", err)
	}
	// Tokens from the retired key still verify while it is published...
	if _, err := c.VerifyIDToken(ctx, oidctest.SignRS256(old, p.Claims("")), ""); err != nil {
		t.Fatalf("old key still published: %v", err)
	}
	// ...and stop once it is removed and the cache has expired.
	p.SetKeys(p.SigningKey())
	time.Sleep(250 * time.Millisecond)
	if _, err := c.VerifyIDToken(ctx, oidctest.SignRS256(old, p.Claims("")), ""); !errors.Is(err, ssojet.ErrInvalidIDToken) {
		t.Fatalf("retired key accepted: %v", err)
	}
}

func TestRefresh(t *testing.T) {
	ctx := context.Background()
	p := oidctest.New(t)
	p.RotateRefreshTokens = true
	c := newClient(t, p)
	tx, q := login(t, c)
	tok, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code"))
	if err != nil {
		t.Fatal(err)
	}

	r, err := c.Refresh(ctx, tok.RefreshToken, tok.Claims.Subject)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if r.AccessToken == tok.AccessToken || r.RefreshToken == tok.RefreshToken || r.Claims == nil || r.Claims.Subject != p.Subject {
		t.Fatalf("refresh result: %+v", r)
	}
	if _, err := c.Refresh(ctx, tok.RefreshToken, ""); err == nil {
		t.Fatal("rotated-out refresh token accepted")
	}
	if _, err := c.Refresh(ctx, "", ""); !errors.Is(err, ssojet.ErrNoRefreshToken) {
		t.Fatalf("got %v", err)
	}

	p.RefreshSubject = "someone-else"
	if _, err := c.Refresh(ctx, r.RefreshToken, p.Subject); !errors.Is(err, ssojet.ErrSubjectMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestRefreshKeepsRefreshTokenWhenNotRotated(t *testing.T) {
	ctx := context.Background()
	p := oidctest.New(t)
	c := newClient(t, p)
	tx, q := login(t, c)
	tok, _ := c.Exchange(ctx, tx, q.Get("state"), q.Get("code"))
	r, err := c.Refresh(ctx, tok.RefreshToken, "")
	if err != nil || r.RefreshToken != tok.RefreshToken {
		t.Fatalf("got %v %+v", err, r)
	}
}

func TestLogoutURL(t *testing.T) {
	p := oidctest.New(t)
	c := newClient(t, p)
	if _, ok := c.LogoutURL("http://localhost:3000/", "idt"); ok {
		t.Fatal("no end_session_endpoint advertised")
	}
	p.EndSession = true
	c = newClient(t, p)
	u, ok := c.LogoutURL("http://localhost:3000/", "idt")
	if !ok {
		t.Fatal("end_session_endpoint advertised")
	}
	parsed, _ := url.Parse(u)
	q := parsed.Query()
	if parsed.Path != "/logout" || q.Get("post_logout_redirect_uri") != "http://localhost:3000/" ||
		q.Get("id_token_hint") != "idt" || q.Get("client_id") != p.ClientID {
		t.Fatalf("logout URL %s", u)
	}
}

func TestUserInfo(t *testing.T) {
	ctx := context.Background()
	p := oidctest.New(t)
	c := newClient(t, p)
	ui, err := c.UserInfo(ctx, "at_valid")
	if err != nil {
		t.Fatal(err)
	}
	if ui.Subject != p.Subject || ui.Email != "jane@example.com" || !ui.EmailVerified {
		t.Fatalf("%+v", ui)
	}
	var extra struct {
		Tenants []string `json:"tenants"`
	}
	if err := ui.Decode(&extra); err != nil || len(extra.Tenants) != 1 {
		t.Fatalf("decode: %v %+v", err, extra)
	}
	if _, err := c.UserInfo(ctx, "bad"); err == nil {
		t.Fatal("want error for a rejected access token")
	}
}

func TestClaimsRoundTrip(t *testing.T) {
	var c ssojet.Claims
	in := `{"iss":"https://x/","sub":"u1","aud":"c1","exp":1700000000,"iat":1690000000,"email_verified":"true","tenants":[{"id":"t1"}]}`
	if err := json.Unmarshal([]byte(in), &c); err != nil {
		t.Fatal(err)
	}
	if c.Subject != "u1" || c.Audience[0] != "c1" || !c.EmailVerified || c.Expiry.Unix() != 1700000000 {
		t.Fatalf("%+v", c)
	}
	var extra struct {
		Tenants []struct{ ID string } `json:"tenants"`
	}
	if err := c.Decode(&extra); err != nil || extra.Tenants[0].ID != "t1" {
		t.Fatal("decode extra claims")
	}
	out, _ := json.Marshal(c)
	if string(out) != in {
		t.Fatalf("round trip: %s", out)
	}
	if err := json.Unmarshal([]byte(`{"aud":5}`), &c); err == nil {
		t.Fatal("bad aud accepted")
	}
	var empty ssojet.Claims
	if b, _ := json.Marshal(empty); string(b) != "{}" || empty.Decode(&extra) == nil {
		t.Fatal("empty claims")
	}
}

func TestCustomAndPathIssuer(t *testing.T) {
	p := oidctest.New(t)
	// A custom token issuer: discovery stays on the domain, tokens carry the custom iss.
	c := newClient(t, p, func(cfg *ssojet.Config) { cfg.Issuer = "https://login.example.com" })
	if c.Issuer() != "https://login.example.com" {
		t.Fatal(c.Issuer())
	}
	cl := p.Claims("")
	cl["iss"] = "https://login.example.com"
	if _, err := c.VerifyIDToken(context.Background(), p.Sign(cl), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyIDToken(context.Background(), p.Sign(p.Claims("")), ""); !errors.Is(err, ssojet.ErrInvalidIDToken) {
		t.Fatal("domain issuer accepted where a custom issuer is configured")
	}
	// An issuer on the domain with a path: discovery is read under it.
	_, err := ssojet.NewClient(context.Background(), ssojet.Config{
		Domain: p.Server.URL, Issuer: p.Server.URL + "/v1", ClientID: "a", ClientSecret: "b", RedirectURL: redirectURL,
	})
	if err == nil || !strings.Contains(err.Error(), "discovery") {
		t.Fatalf("want a discovery error for /v1/, got %v", err)
	}
}

func TestTokenEndpointAuthStyle(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		methods []string
		want    string
	}{
		{nil, "basic"},
		{[]string{"client_secret_basic", "client_secret_post"}, "post"},
		{[]string{"client_secret_basic"}, "basic"},
	} {
		p := oidctest.New(t)
		p.AuthMethods = tc.methods
		p.ClientSecret = "s3cr+t/with=reserved:chars"
		if tc.methods == nil {
			p.AuthMethods = []string{}
		}
		c := newClient(t, p)
		tx, q := login(t, c)
		if _, err := c.Exchange(ctx, tx, q.Get("state"), q.Get("code")); err != nil {
			t.Fatalf("%v: %v", tc.methods, err)
		}
		if p.LastAuthStyle != tc.want {
			t.Fatalf("%v: authenticated with %s, want %s", tc.methods, p.LastAuthStyle, tc.want)
		}
	}
}
