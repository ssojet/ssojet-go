# SSOJet Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/ssojet/ssojet-go.svg)](https://pkg.go.dev/github.com/ssojet/ssojet-go)

The official Go SDK for [SSOJet](https://ssojet.com): sign users in with
OpenID Connect, manage users and tenants with the Management API, and verify
webhooks.

| Package | What it does |
|---|---|
| [`ssojet`](https://pkg.go.dev/github.com/ssojet/ssojet-go) | OIDC client: authorization URL (PKCE, state, nonce), code exchange, ID token verification, refresh, userinfo, logout URL |
| [`ssojethttp`](https://pkg.go.dev/github.com/ssojet/ssojet-go/ssojethttp) | net/http login, callback and logout handlers, session middleware, encrypted cookie sessions |
| [`management`](https://pkg.go.dev/github.com/ssojet/ssojet-go/management) | Management API: users, tenants, members, invitations, roles, permissions, directories, admin portal, webhooks, events |
| [`webhook`](https://pkg.go.dev/github.com/ssojet/ssojet-go/webhook) | Webhook signature verification (Standard Webhooks) |

Dependencies: [`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2)
and [`github.com/coreos/go-oidc/v3`](https://pkg.go.dev/github.com/coreos/go-oidc/v3)
for login; the standard library for everything else.

## Install

```sh
go get github.com/ssojet/ssojet-go
```

Requires Go 1.24 or later.

## Sign users in (net/http)

```go
client, err := ssojet.NewClient(ctx, ssojet.Config{
	Domain:       "acme.auth.ssojet.com",
	ClientID:     os.Getenv("SSOJET_CLIENT_ID"),
	ClientSecret: os.Getenv("SSOJET_CLIENT_SECRET"),
	RedirectURL:  os.Getenv("SSOJET_REDIRECT_URI"), // e.g. https://app.example.com/auth/callback
})
if err != nil {
	log.Fatal(err)
}

key, err := ssojethttp.DecodeKey(os.Getenv("SSOJET_SESSION_ENCRYPTION_KEY")) // openssl rand -base64 32
if err != nil {
	log.Fatal(err)
}
auth, err := ssojethttp.New(ssojethttp.Config{Client: client, SessionKey: key})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
auth.Mount(mux) // GET /auth/login, GET /auth/callback, POST /auth/logout
mux.Handle("/dashboard", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	s, _ := ssojethttp.SessionFromContext(r.Context())
	fmt.Fprintf(w, "Hello %s", s.Claims.Email)
})))
```

- **Login**: link to `/auth/login?returnTo=/dashboard`. `returnTo` must be
  a path on your site; anything else falls back to `/`. The login route also
  forwards `connection_id`, `connection`, `organization`, `login_hint` and
  `prompt` to SSOJet (e.g. `/auth/login?connection=okta&login_hint=jane@example.com`);
  any other query parameter is ignored.
- **Logout** is a POST carrying the session's CSRF token:

  ```html
  <form method="post" action="/auth/logout">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <button>Sign out</button>
  </form>
  ```

  Get the token with `auth.CSRFToken(r)`; JavaScript clients can send it in
  the `X-CSRF-Token` header instead.
- **Calling your APIs**: `auth.AccessToken(w, r)` returns the access token,
  refreshing it (and rewriting the cookie) shortly before it expires.
- **Local development** over `http://localhost`: set `InsecureCookies: true`.

A runnable app is in [`examples/login`](examples/login).

### Gin

Use the net/http handlers through Gin's adapters; no extra module needed.

```go
r := gin.New()
r.GET("/auth/login", gin.WrapH(auth.Login()))
r.GET("/auth/callback", gin.WrapH(auth.Callback()))
r.POST("/auth/logout", gin.WrapH(auth.Logout()))

requireSession := func(c *gin.Context) {
	passed := false
	auth.RequireSession(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		passed = true
		c.Request = r // carries the session in its context
	})).ServeHTTP(c.Writer, c.Request)
	if !passed {
		c.Abort() // RequireSession already wrote the redirect or 401
		return
	}
	c.Next()
}

r.GET("/dashboard", requireSession, func(c *gin.Context) {
	s, _ := ssojethttp.SessionFromContext(c.Request.Context())
	c.String(http.StatusOK, "Hello %s", s.Claims.Email)
})
```

### Echo

```go
e := echo.New()
e.GET("/auth/login", echo.WrapHandler(auth.Login()))
e.GET("/auth/callback", echo.WrapHandler(auth.Callback()))
e.POST("/auth/logout", echo.WrapHandler(auth.Logout()))

app := e.Group("/app", echo.WrapMiddleware(auth.RequireSession))
app.GET("/dashboard", func(c echo.Context) error {
	s, _ := ssojethttp.SessionFromContext(c.Request().Context())
	return c.String(http.StatusOK, "Hello "+s.Claims.Email)
})
```

chi, gorilla/mux and other routers accept `http.Handler` and
`func(http.Handler) http.Handler` directly.

### Without the handlers

`ssojet.Client` is usable on its own when you keep the login state yourself:

```go
req, err := client.AuthCodeURL(ssojet.WithLoginHint("jane@acme.com"))
// Store req.Transaction (state, nonce, PKCE verifier) server-side or in an
// encrypted, HttpOnly cookie, then redirect to req.URL.

// In the callback:
if err := ssojet.CallbackError(r.URL.Query()); err != nil { ... }
tokens, err := client.Exchange(ctx, tx, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
// tokens.Claims is the verified ID token: Subject, Email, ...

var extra struct{ Tenants []string `json:"tenants"` }
_ = tokens.Claims.Decode(&extra)

refreshed, err := client.Refresh(ctx, tokens.RefreshToken, tokens.Claims.Subject)
logoutURL, ok := client.LogoutURL("https://app.example.com/", tokens.IDToken)
```

## Management API

```go
mgmt, err := management.New(management.Config{
	ClientID:     os.Getenv("SSOJET_MANAGEMENT_CLIENT_ID"),
	ClientSecret: os.Getenv("SSOJET_MANAGEMENT_CLIENT_SECRET"),
})

// One page.
page, err := mgmt.Tenants.List(ctx, &management.ListTenantsParams{ListParams: management.ListParams{Limit: 50}})

// Every item, across pages.
it := mgmt.Users.All(ctx, nil)
for it.Next() {
	fmt.Println(it.Current().Email)
}
if err := it.Err(); err != nil { ... }

// Or, with range-over-func:
for user, err := range mgmt.Users.All(ctx, nil).Seq() { ... }

tenant, err := mgmt.Tenants.Create(ctx, management.CreateTenantParams{Name: "acme", Domains: []string{"acme.com"}})
inv, err := mgmt.Invitations.Invite(ctx, tenant.ID, management.InviteParams{
	Invitee: management.Person{Email: "it@acme.com"},
	Inviter: management.Person{Email: "you@example.com"},
	RoleIDs: []string{adminRoleID},
})
link, err := mgmt.AdminPortal.GenerateLink(ctx, tenant.ID)
```

Services: `Users`, `Tenants`, `Members`, `Invitations`, `Roles`,
`Permissions`, `Directories`, `AdminPortal`, `Webhooks`, `Events`.

- The client-credentials token is cached, renewed a minute before expiry,
  and fetched once for any number of concurrent callers.
- Rate-limited requests and transient server errors are retried with
  exponential backoff and jitter, honoring `Retry-After`
  (`Config.MaxRetries`, default 3). After a server error only idempotent
  requests (GET, PUT, DELETE) are retried, so a create is never duplicated.
- Errors from the API are `*management.APIError`:

  ```go
  var apiErr *management.APIError
  if errors.As(err, &apiErr) {
  	log.Printf("%d %s: %s (request %s)", apiErr.StatusCode, apiErr.Code, apiErr.Description, apiErr.RequestID)
  }
  if management.IsNotFound(err) { ... }
  ```

A management client can act on every tenant of the environment. Use it from
server code only, and check that the signed-in user may perform an action
before performing it for them.

## Webhooks

```go
http.HandleFunc("/webhooks/ssojet", func(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	event, err := webhook.Verify(body, r.Header, os.Getenv("SSOJET_WEBHOOK_SECRET"))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// event.ID is stable across retries: process each event once.
	switch event.Type {
	case "user.created":
		// json.Unmarshal(event.Data, &yourType)
	}
	w.WriteHeader(http.StatusNoContent)
})
```

`Verify` checks the `webhook-signature` header (HMAC-SHA256 over
`id.timestamp.body`, Standard Webhooks) in constant time and refuses
deliveries more than five minutes old or ahead (`webhook.WithTolerance`).
Pass the raw body: re-encoded JSON will not match. `webhook.Sign` produces
signatures for testing your own handler.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and what
the SDK does to protect you.

## Development

```sh
go vet ./...
go test -race ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Tests run entirely in process: an `httptest` OpenID Connect provider with
generated RSA keys and a fake Management API. Nothing contacts SSOJet.

## License

[MIT](LICENSE)
