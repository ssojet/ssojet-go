package ssojethttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ssojet/ssojet-go"
	"github.com/ssojet/ssojet-go/internal/oidctest"
)

// browser keeps cookies like a browser would (it ignores Secure, since the
// test servers are plain http) and never follows redirects by itself.
type browser struct {
	t       *testing.T
	cookies map[string]*http.Cookie
	last    []*http.Cookie // Set-Cookie headers of the last response
	client  *http.Client
}

func newBrowser(t *testing.T) *browser {
	return &browser{t: t, cookies: map[string]*http.Cookie{}, client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b *browser) do(req *http.Request) *http.Response {
	b.t.Helper()
	for _, c := range b.cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	b.last = resp.Cookies()
	for _, c := range b.last {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return resp
}

func (b *browser) get(u string, header ...string) *http.Response {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return b.do(req)
}

func (b *browser) postForm(u string, form url.Values, header ...string) *http.Response {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return b.do(req)
}

func (b *browser) setCookie(name string) *http.Cookie {
	for _, c := range b.last {
		if c.Name == name {
			return c
		}
	}
	return nil
}

type app struct {
	t        *testing.T
	provider *oidctest.Provider
	server   *httptest.Server
	handler  *Handler
	client   *ssojet.Client
	key      []byte
}

func testKey(t *testing.T) []byte {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func newApp(t *testing.T, mutate ...func(*Config)) *app {
	t.Helper()
	a := &app{t: t, provider: oidctest.New(t), key: testKey(t)}
	mux := http.NewServeMux()
	a.server = httptest.NewServer(mux)
	t.Cleanup(a.server.Close)
	a.client = a.newClient(t)
	cfg := Config{Client: a.client, SessionKey: a.key}
	for _, m := range mutate {
		m(&cfg)
	}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.handler = h
	h.Mount(mux)
	mux.Handle("/protected", h.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := SessionFromContext(r.Context())
		fmt.Fprintf(w, "hello %s csrf=%s", s.Claims.Subject, h.CSRFToken(r))
	})))
	mux.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, err := h.AccessToken(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Access-Token", at)
	}))
	mux.Handle("/maybe", h.LoadSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := SessionFromContext(r.Context()); ok {
			w.Header().Set("X-Signed-In", "yes")
		}
	})))
	return a
}

func (a *app) newClient(t *testing.T) *ssojet.Client {
	c, err := ssojet.NewClient(context.Background(), ssojet.Config{
		Domain:       a.provider.Server.URL,
		ClientID:     a.provider.ClientID,
		ClientSecret: a.provider.ClientSecret,
		RedirectURL:  a.server.URL + "/auth/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// login drives the whole browser flow and returns the final redirect.
func (a *app) login(b *browser, returnTo string) *http.Response {
	a.t.Helper()
	u := a.server.URL + "/auth/login"
	if returnTo != "" {
		u += "?returnTo=" + url.QueryEscape(returnTo)
	}
	resp := b.get(u)
	if resp.StatusCode != http.StatusFound {
		a.t.Fatalf("login: %d", resp.StatusCode)
	}
	resp = b.get(resp.Header.Get("Location")) // the provider signs in at once
	if resp.StatusCode != http.StatusFound {
		a.t.Fatalf("authorize: %d", resp.StatusCode)
	}
	return b.get(resp.Header.Get("Location")) // the callback
}

const sessionCookie = "__Host-ssojet_session"
const txCookie = "__Host-ssojet_session_tx"

func TestLoginFlowEndToEnd(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)

	// An anonymous browser navigation is sent to login, keeping its target.
	resp := b.get(a.server.URL+"/protected?x=1", "Accept", "text/html")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/auth/login?returnTo=%2Fprotected%3Fx%3D1" {
		t.Fatalf("protected: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = b.get(a.server.URL + resp.Header.Get("Location"))
	tx := b.setCookie(txCookie)
	if tx == nil {
		t.Fatal("no transaction cookie")
	}
	assertFlags(t, tx)
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("login response must not be cached")
	}
	authURL, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(resp.Header.Get("Location"), a.provider.Server.URL+"/authorize") || authURL.Query().Get("code_challenge") == "" {
		t.Fatalf("login redirect %s", resp.Header.Get("Location"))
	}
	if strings.Contains(tx.Value, authURL.Query().Get("state")) {
		t.Error("transaction cookie must be encrypted")
	}

	resp = b.get(resp.Header.Get("Location"))
	resp = b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/protected?x=1" {
		t.Fatalf("callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	sc := b.setCookie(sessionCookie)
	if sc == nil {
		t.Fatal("no session cookie")
	}
	assertFlags(t, sc)
	if sc.MaxAge != int(DefaultSessionTTL/time.Second) {
		t.Errorf("session Max-Age %d", sc.MaxAge)
	}
	if c := b.setCookie(txCookie); c == nil || c.MaxAge >= 0 {
		t.Error("callback must clear the transaction cookie")
	}

	req, _ := http.NewRequest(http.MethodGet, a.server.URL+"/protected", nil)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	body := readBody(t, req)
	if !strings.HasPrefix(body, "hello "+a.provider.Subject) {
		t.Fatalf("protected body %q", body)
	}
	if resp := b.get(a.server.URL + "/maybe"); resp.Header.Get("X-Signed-In") != "yes" {
		t.Error("LoadSession did not load the session")
	}
}

func readBody(t *testing.T, req *http.Request) string {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func assertFlags(t *testing.T, c *http.Cookie) {
	t.Helper()
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie %s flags: HttpOnly=%v Secure=%v SameSite=%v Path=%q Domain=%q", c.Name, c.HttpOnly, c.Secure, c.SameSite, c.Path, c.Domain)
	}
}

func TestOpenRedirectRejected(t *testing.T) {
	for _, target := range []string{
		"https://evil.example.com/", "//evil.example.com", "/\\evil.example.com", "\\\\evil.example.com",
		"javascript:alert(1)", "/%2F%2Fevil.example.com", "/\tevil", "evil.example.com", "/a\\b",
	} {
		t.Run(target, func(t *testing.T) {
			a := newApp(t)
			resp := a.login(newBrowser(t), target)
			if loc := resp.Header.Get("Location"); loc != "/" {
				t.Fatalf("returnTo %q redirected to %q", target, loc)
			}
		})
	}
}

func TestSafeReturnTo(t *testing.T) {
	ok := []string{"/", "/dashboard", "/a/b?c=d#e", "/search?q=//x"}
	for _, s := range ok {
		if got := SafeReturnTo(s, "/f"); got != s {
			t.Errorf("%q -> %q", s, got)
		}
	}
	bad := []string{"", "x", "//x", "/\\x", "http://x", "/\x00", "/\x7f", "/" + strings.Repeat("a", 3000), "/%5cevil"}
	for _, s := range bad {
		if got := SafeReturnTo(s, "/f"); got != "/f" {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestRequireSessionAPI(t *testing.T) {
	a := newApp(t)
	resp := newBrowser(t).get(a.server.URL+"/protected", "Accept", "application/json")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("got %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, a.server.URL+"/protected", nil)
	req.Header.Set("Accept", "text/html")
	if resp := newBrowser(t).do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST without session: %d", resp.StatusCode)
	}
}

func TestCallbackFailures(t *testing.T) {
	t.Run("no transaction cookie", func(t *testing.T) {
		a := newApp(t)
		resp := newBrowser(t).get(a.server.URL + "/auth/callback?code=x&state=y")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("state forged", func(t *testing.T) {
		a := newApp(t)
		b := newBrowser(t)
		resp := b.get(a.server.URL + "/auth/login")
		resp = b.get(resp.Header.Get("Location"))
		cb, _ := url.Parse(resp.Header.Get("Location"))
		q := cb.Query()
		q.Set("state", "forged")
		cb.RawQuery = q.Encode()
		resp = b.get(cb.String())
		if resp.StatusCode != http.StatusBadRequest || b.cookies[sessionCookie] != nil {
			t.Fatalf("got %d", resp.StatusCode)
		}
		if _, ok := b.cookies[txCookie]; ok {
			t.Fatal("transaction must be cleared after a failed callback")
		}
	})
	t.Run("provider error", func(t *testing.T) {
		var got error
		a := newApp(t, func(c *Config) {
			c.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
				got = err
				w.WriteHeader(http.StatusTeapot)
			}
		})
		b := newBrowser(t)
		b.get(a.server.URL + "/auth/login")
		resp := b.get(a.server.URL + "/auth/callback?error=access_denied&error_description=%3Cscript%3E")
		var oe *ssojet.OAuthError
		if resp.StatusCode != http.StatusTeapot || !errors.As(got, &oe) || oe.Code != "access_denied" {
			t.Fatalf("got %d %v", resp.StatusCode, got)
		}
	})
	t.Run("default error page does not reflect input", func(t *testing.T) {
		a := newApp(t)
		req, _ := http.NewRequest(http.MethodGet, a.server.URL+"/auth/callback?error=x&error_description=%3Cscript%3E", nil)
		if body := readBody(t, req); strings.Contains(body, "<script>") {
			t.Fatal("error description reflected")
		}
	})
	t.Run("expired transaction", func(t *testing.T) {
		a := newApp(t)
		b := newBrowser(t)
		resp := b.get(a.server.URL + "/auth/login")
		resp = b.get(resp.Header.Get("Location"))
		a.handler.now = func() time.Time { return time.Now().Add(TransactionTTL + time.Second) }
		if resp = b.get(resp.Header.Get("Location")); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("transaction sealed with another key", func(t *testing.T) {
		a := newApp(t)
		other := newApp(t)
		b := newBrowser(t)
		resp := b.get(other.server.URL + "/auth/login")
		resp = b.get(resp.Header.Get("Location"))
		cb, _ := url.Parse(resp.Header.Get("Location"))
		if resp = b.get(a.server.URL + "/auth/callback?" + cb.RawQuery); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("session cookie replayed as transaction", func(t *testing.T) {
		a := newApp(t)
		b := newBrowser(t)
		a.login(b, "")
		b.cookies[txCookie] = &http.Cookie{Name: txCookie, Value: b.cookies[sessionCookie].Value}
		if resp := b.get(a.server.URL + "/auth/callback?code=x&state=y"); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("wrong method", func(t *testing.T) {
		a := newApp(t)
		resp := newBrowser(t).postForm(a.server.URL+"/auth/callback", url.Values{})
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("got %d", resp.StatusCode)
		}
		resp = newBrowser(t).postForm(a.server.URL+"/auth/login", url.Values{})
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("bad id token", func(t *testing.T) {
		a := newApp(t)
		a.provider.IDTokenClaims = func(c map[string]any) { c["aud"] = "someone-else" }
		resp := a.login(newBrowser(t), "")
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
}

func TestSessionFixation(t *testing.T) {
	a := newApp(t)
	attacker := newBrowser(t)
	a.login(attacker, "")
	planted := attacker.cookies[sessionCookie]
	attackerSession, err := a.handler.readSession(requestWith(planted))
	if err != nil {
		t.Fatal(err)
	}

	victim := newBrowser(t)
	victim.cookies[sessionCookie] = planted
	a.login(victim, "")
	got, err := a.handler.readSession(requestWith(victim.cookies[sessionCookie]))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == attackerSession.ID || got.CSRFToken == attackerSession.CSRFToken || victim.cookies[sessionCookie].Value == planted.Value {
		t.Fatal("login must replace a pre-existing session")
	}
}

func requestWith(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func TestLogout(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	s, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))
	logout := a.server.URL + "/auth/logout"

	if resp := b.get(logout); resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
		t.Fatalf("GET logout: %d", resp.StatusCode)
	}
	cases := []struct {
		name   string
		form   url.Values
		header []string
	}{
		{"no token", url.Values{}, nil},
		{"wrong token", url.Values{CSRFFormField: {"wrong"}}, nil},
		{"cross-site", url.Values{CSRFFormField: {s.CSRFToken}}, []string{"Sec-Fetch-Site", "cross-site"}},
		{"foreign origin", url.Values{CSRFFormField: {s.CSRFToken}}, []string{"Origin", "https://evil.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if resp := b.postForm(logout, tc.form, tc.header...); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("got %d", resp.StatusCode)
			}
			if b.cookies[sessionCookie] == nil {
				t.Fatal("session cleared by a forged logout")
			}
		})
	}

	resp := b.postForm(logout, url.Values{CSRFFormField: {s.CSRFToken}, "returnTo": {"//evil.example.com"}},
		"Origin", a.server.URL, "Sec-Fetch-Site", "same-origin")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("logout: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if c := b.setCookie(sessionCookie); c == nil || c.MaxAge >= 0 {
		t.Fatal("logout must clear the session cookie")
	}
	if b.cookies[sessionCookie] != nil {
		t.Fatal("session survived logout")
	}
}

func TestLogoutWithHeaderTokenAndIdP(t *testing.T) {
	a := newApp(t)
	a.provider.EndSession = true
	a.client = a.newClient(t) // rediscover with end_session_endpoint
	a.handler.client = a.client
	b := newBrowser(t)
	a.login(b, "")
	s, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))

	req, _ := http.NewRequest(http.MethodPost, a.server.URL+"/auth/logout", nil)
	req.Header.Set(CSRFHeader, s.CSRFToken)
	resp := b.do(req)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/logout" || loc.Query().Get("id_token_hint") != s.IDToken ||
		loc.Query().Get("post_logout_redirect_uri") != a.server.URL+"/" {
		t.Fatalf("logout: %d %s", resp.StatusCode, loc)
	}
}

func TestLogoutWithoutSession(t *testing.T) {
	a := newApp(t)
	resp := newBrowser(t).postForm(a.server.URL+"/auth/logout", url.Values{"returnTo": {"/bye"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/bye" {
		t.Fatalf("got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestTamperedAndExpiredSession(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	c := *b.cookies[sessionCookie]
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c.Value, sealPrefix))
	raw[len(raw)-1] ^= 1
	c.Value = sealPrefix + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := a.handler.readSession(requestWith(&c)); !errors.Is(err, ErrNoSession) {
		t.Fatal("tampered session accepted")
	}
	for _, v := range []string{"", "garbage", "v1.", "v1.!!!", "v1.AAAA"} {
		if _, err := a.handler.readSession(requestWith(&http.Cookie{Name: sessionCookie, Value: v})); !errors.Is(err, ErrNoSession) {
			t.Fatalf("%q accepted", v)
		}
	}
	a.handler.now = func() time.Time { return time.Now().Add(DefaultSessionTTL + time.Second) }
	if _, err := a.handler.readSession(requestWith(b.cookies[sessionCookie])); !errors.Is(err, ErrNoSession) {
		t.Fatal("expired session accepted")
	}
}

func TestSessionFromOtherIssuerRejected(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	// Same key, different SSOJet project.
	other := newApp(t, func(c *Config) {})
	h, _ := New(Config{Client: other.client, SessionKey: a.key})
	if _, err := h.readSession(requestWith(b.cookies[sessionCookie])); !errors.Is(err, ErrNoSession) {
		t.Fatal("session of another issuer accepted")
	}
}

func TestKeyRotation(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	rotated, err := New(Config{Client: a.client, SessionKey: testKey(t), PreviousSessionKeys: [][]byte{a.key}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.readSession(requestWith(b.cookies[sessionCookie])); err != nil {
		t.Fatalf("previous key no longer decrypts: %v", err)
	}
	fresh, _ := New(Config{Client: a.client, SessionKey: testKey(t)})
	if _, err := fresh.readSession(requestWith(b.cookies[sessionCookie])); err == nil {
		t.Fatal("unknown key decrypted the session")
	}
}

func TestAccessTokenRefresh(t *testing.T) {
	a := newApp(t)
	a.provider.RotateRefreshTokens = true
	b := newBrowser(t)
	a.login(b, "")
	before, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))

	resp := b.get(a.server.URL + "/token")
	if resp.Header.Get("X-Access-Token") != before.AccessToken || b.setCookie(sessionCookie) != nil {
		t.Fatal("a fresh token must be returned as is, without rewriting the cookie")
	}

	a.handler.now = func() time.Time { return time.Now().Add(time.Hour - 30*time.Second) }
	resp = b.get(a.server.URL + "/token")
	at := resp.Header.Get("X-Access-Token")
	if at == "" || at == before.AccessToken || b.setCookie(sessionCookie) == nil {
		t.Fatalf("refresh did not happen: %d", resp.StatusCode)
	}
	after, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))
	if after.AccessToken != at || after.RefreshToken == before.RefreshToken || after.ID != before.ID || after.CSRFToken != before.CSRFToken {
		t.Fatal("refreshed session not stored correctly")
	}

	// A refresh the provider rejects ends the session.
	b.cookies[sessionCookie] = &http.Cookie{Name: sessionCookie, Value: mustSeal(t, a.handler, before)}
	resp = b.get(a.server.URL + "/token")
	if resp.StatusCode != http.StatusUnauthorized || b.cookies[sessionCookie] != nil {
		t.Fatalf("revoked refresh token: %d", resp.StatusCode)
	}

	if resp := newBrowser(t).get(a.server.URL + "/token"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("no session")
	}
}

func mustSeal(t *testing.T, h *Handler, s *Session) string {
	rec := httptest.NewRecorder()
	if err := h.writeSession(rec, httptest.NewRequest(http.MethodGet, "/", nil), s); err != nil {
		t.Fatal(err)
	}
	return rec.Result().Cookies()[0].Value
}

func TestLargeSessionIsChunked(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	s, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))
	s.AccessToken = strings.Repeat("x", 6000)

	rec := httptest.NewRecorder()
	if err := a.handler.writeSession(rec, requestWith(b.cookies[sessionCookie]), s); err != nil {
		t.Fatal(err)
	}
	var chunks []*http.Cookie
	cleared := false
	for _, c := range rec.Result().Cookies() {
		switch {
		case c.Name == sessionCookie && c.MaxAge < 0:
			cleared = true
		case strings.HasPrefix(c.Name, sessionCookie+"."):
			if len(c.String()) > 4096 {
				t.Fatalf("cookie %s is %d bytes", c.Name, len(c.String()))
			}
			chunks = append(chunks, c)
		}
	}
	if len(chunks) < 2 || !cleared {
		t.Fatalf("chunks=%d cleared=%v", len(chunks), cleared)
	}
	got, err := a.handler.readSession(requestWith(chunks...))
	if err != nil || got.AccessToken != s.AccessToken {
		t.Fatalf("chunked session: %v", err)
	}

	// Back to a small session: the stale chunks are cleared.
	s.AccessToken = "small"
	rec = httptest.NewRecorder()
	if err := a.handler.writeSession(rec, requestWith(chunks...), s); err != nil {
		t.Fatal(err)
	}
	clearedChunks := 0
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, sessionCookie+".") && c.MaxAge < 0 {
			clearedChunks++
		}
	}
	if clearedChunks != len(chunks) {
		t.Fatalf("cleared %d of %d chunks", clearedChunks, len(chunks))
	}

	s.AccessToken = strings.Repeat("x", maxChunks*maxCookieValue)
	if err := a.handler.writeSession(httptest.NewRecorder(), requestWith(), s); !errors.Is(err, errSessionTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	a := newApp(t)
	cases := map[string]Config{
		"no client":         {SessionKey: a.key},
		"no key":            {Client: a.client},
		"short key":         {Client: a.client, SessionKey: []byte("short")},
		"repeated byte key": {Client: a.client, SessionKey: bytes.Repeat([]byte{7}, KeySize)},
		"bad previous key":  {Client: a.client, SessionKey: a.key, PreviousSessionKeys: [][]byte{{1}}},
		"__Host insecure":   {Client: a.client, SessionKey: a.key, CookieName: "__Host-x", InsecureCookies: true},
		"__Host domain":     {Client: a.client, SessionKey: a.key, CookieName: "__Host-x", CookieDomain: "example.com"},
		"__Secure insecure": {Client: a.client, SessionKey: a.key, CookieName: "__Secure-x", InsecureCookies: true},
	}
	for name, cfg := range cases {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	h, err := New(Config{Client: a.client, SessionKey: a.key, InsecureCookies: true, CookiePath: "/app"})
	if err != nil || h.cookieName != "ssojet_session" || h.txName != "ssojet_session_tx" {
		t.Fatalf("insecure defaults: %v %s", err, h.cookieName)
	}
	c := h.cookie("n", "v", 1)
	if c.Secure || !c.HttpOnly || c.Path != "/app" {
		t.Fatal("insecure cookie flags")
	}
}

func TestDecodeKey(t *testing.T) {
	k := testKey(t)
	for _, s := range []string{
		hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), base64.RawURLEncoding.EncodeToString(k),
		" " + base64.URLEncoding.EncodeToString(k) + "\n",
	} {
		got, err := DecodeKey(s)
		if err != nil || !bytes.Equal(got, k) {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if _, err := DecodeKey("too-short"); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestSessionPayloadHasNoPlaintextTokens(t *testing.T) {
	a := newApp(t)
	b := newBrowser(t)
	a.login(b, "")
	s, _ := a.handler.readSession(requestWith(b.cookies[sessionCookie]))
	if strings.Contains(b.cookies[sessionCookie].Value, s.AccessToken) {
		t.Fatal("access token visible in cookie")
	}
	js, _ := json.Marshal(s.Claims)
	if !strings.Contains(string(js), a.provider.Subject) {
		t.Fatal("claims lost")
	}
}

// loginRedirect requests the login route with query and returns the
// authorization URL it redirects to.
func loginRedirect(t *testing.T, a *app, query string, opts ...ssojet.AuthOption) *url.URL {
	t.Helper()
	srv := httptest.NewServer(a.handler.Login(opts...))
	t.Cleanup(srv.Close)
	resp := newBrowser(t).get(srv.URL + "/auth/login?" + query)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestLoginForwardsAllowedParams(t *testing.T) {
	a := newApp(t)
	values := map[string]string{
		"connection_id": "conn_123", "connection": "okta", "organization": "org_456",
		"login_hint": "jane@example.com", "prompt": "login",
	}
	for _, name := range ForwardedLoginParams {
		t.Run(name, func(t *testing.T) {
			q := loginRedirect(t, a, name+"="+url.QueryEscape(values[name])).Query()
			if q.Get(name) != values[name] {
				t.Fatalf("%s = %q, want %q", name, q.Get(name), values[name])
			}
		})
	}
	all := url.Values{}
	for k, v := range values {
		all.Set(k, v)
	}
	q := loginRedirect(t, a, all.Encode()).Query()
	for k, v := range values {
		if q.Get(k) != v {
			t.Errorf("together: %s = %q, want %q", k, q.Get(k), v)
		}
	}
}

func TestLoginDropsUnknownAndReservedParams(t *testing.T) {
	a := newApp(t)
	q := loginRedirect(t, a, "foo=bar&acr_values=x&returnTo=%2Fx&state=forged&redirect_uri="+
		url.QueryEscape("https://evil.example.com/cb")+"&client_id=other&login_hint=").Query()
	for _, k := range []string{"foo", "acr_values", "returnTo", "login_hint"} {
		if q.Has(k) {
			t.Errorf("%s forwarded: %q", k, q.Get(k))
		}
	}
	if q.Get("state") == "forged" || q.Get("client_id") != a.provider.ClientID ||
		q.Get("redirect_uri") != a.server.URL+"/auth/callback" {
		t.Fatalf("reserved parameter overridden: %v", q)
	}
}

func TestLoginEncodesForwardedValues(t *testing.T) {
	a := newApp(t)
	hint := "a+b&prompt=none @example.com"
	u := loginRedirect(t, a, "login_hint="+url.QueryEscape(hint))
	if got := u.Query().Get("login_hint"); got != hint {
		t.Fatalf("login_hint = %q, want %q", got, hint)
	}
	if u.Query().Has("prompt") {
		t.Fatalf("injected prompt: %s", u.RawQuery)
	}
}

func TestLoginQueryParamOverridesOption(t *testing.T) {
	a := newApp(t)
	q := loginRedirect(t, a, "prompt=login", ssojet.WithPrompt("consent"), ssojet.WithParam("organization", "acme")).Query()
	if q.Get("prompt") != "login" || q.Get("organization") != "acme" {
		t.Fatalf("got prompt=%q organization=%q", q.Get("prompt"), q.Get("organization"))
	}
}

func TestLogoutReturnToFromQuery(t *testing.T) {
	a := newApp(t)
	resp := newBrowser(t).postForm(a.server.URL+"/auth/logout?returnTo="+url.QueryEscape("/bye"), url.Values{})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/bye" {
		t.Fatalf("got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = newBrowser(t).postForm(a.server.URL+"/auth/logout?returnTo="+url.QueryEscape("https://evil.example.com/"), url.Values{})
	if resp.Header.Get("Location") != "/" {
		t.Fatalf("offsite returnTo honoured: %s", resp.Header.Get("Location"))
	}
}
