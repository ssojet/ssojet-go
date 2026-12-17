package ssojethttp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ssojet/ssojet-go"
)

// Defaults for Config.
const (
	DefaultSessionTTL  = 24 * time.Hour
	DefaultLoginPath   = "/auth/login"
	DefaultLogoutPath  = "/auth/logout"
	DefaultRefreshSkew = time.Minute
	// TransactionTTL is how long a login may take between the redirect to
	// SSOJet and the callback.
	TransactionTTL = 10 * time.Minute
	// CSRFFormField and CSRFHeader carry the CSRF token on logout.
	CSRFFormField = "csrf_token"
	CSRFHeader    = "X-CSRF-Token"
)

// Errors returned by Handler methods and passed to Config.ErrorHandler.
var (
	// ErrNoSession means the request has no valid session.
	ErrNoSession = errors.New("ssojethttp: no session")
	// ErrNoTransaction means the callback arrived without a valid login
	// transaction cookie: it expired, cookies are blocked, or the callback
	// was not started by this browser.
	ErrNoTransaction = errors.New("ssojethttp: no login in progress")
	// ErrCSRF means a logout request failed the CSRF checks.
	ErrCSRF = errors.New("ssojethttp: CSRF check failed")
)

// Config configures a Handler.
type Config struct {
	// Client is the SSOJet client. Its RedirectURL is the callback URL.
	Client *ssojet.Client

	// SessionKey encrypts and authenticates the cookies: 32 random bytes
	// (see DecodeKey). Keep it secret and the same on every instance.
	SessionKey []byte
	// PreviousSessionKeys still decrypt cookies sealed before a key
	// rotation. Remove them once SessionTTL has passed.
	PreviousSessionKeys [][]byte

	// SessionTTL is the absolute lifetime of a session. Default 24h.
	SessionTTL time.Duration

	// CookieName names the session cookie. Default "__Host-ssojet_session"
	// (or "ssojet_session" when the __Host- prefix rules cannot be met:
	// InsecureCookies, CookieDomain or a CookiePath other than "/"). The
	// login transaction cookie is named after it, with "_tx" appended.
	CookieName string
	// CookieDomain and CookiePath scope the cookies. Default: host-only, "/".
	CookieDomain string
	CookiePath   string
	// InsecureCookies drops the Secure flag. For http://localhost
	// development only.
	InsecureCookies bool

	// LoginPath and LogoutPath are where Mount serves the login and logout
	// handlers; RequireSession sends browsers to LoginPath. Defaults
	// DefaultLoginPath and DefaultLogoutPath.
	LoginPath  string
	LogoutPath string

	// DefaultReturnTo is where users land after login when no valid
	// returnTo was given. Default "/".
	DefaultReturnTo string
	// PostLogoutRedirectURL is where SSOJet sends users after logout, when
	// it supports RP-initiated logout; it must be registered with SSOJet.
	// Default: the application's origin followed by "/".
	PostLogoutRedirectURL string

	// RefreshSkew is how long before expiry AccessToken refreshes the access
	// token. Default DefaultRefreshSkew.
	RefreshSkew time.Duration

	// ErrorHandler writes the response when login, callback or logout
	// fails. err may contain text from the query string: escape it before
	// rendering. Default: a plain-text response with a generic message.
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
}

// Handler serves login, callback and logout, and provides session
// middleware. Create it with New.
type Handler struct {
	cfg        Config
	client     *ssojet.Client
	sealer     *sealer
	cookieName string
	txName     string
	cookiePath string
	appOrigin  string
	postLogout string
	now        func() time.Time
}

// New validates cfg and returns a Handler.
func New(cfg Config) (*Handler, error) {
	if cfg.Client == nil {
		return nil, errors.New("ssojethttp: Config.Client is required")
	}
	s, err := newSealer(append([][]byte{cfg.SessionKey}, cfg.PreviousSessionKeys...))
	if err != nil {
		return nil, err
	}
	redirect, err := url.Parse(cfg.Client.RedirectURL())
	if err != nil {
		return nil, err
	}
	h := &Handler{
		cfg:        cfg,
		client:     cfg.Client,
		sealer:     s,
		cookiePath: cfg.CookiePath,
		appOrigin:  redirect.Scheme + "://" + redirect.Host,
		now:        time.Now,
	}
	if h.cookiePath == "" {
		h.cookiePath = "/"
	}
	if h.cfg.SessionTTL <= 0 {
		h.cfg.SessionTTL = DefaultSessionTTL
	}
	if h.cfg.RefreshSkew <= 0 {
		h.cfg.RefreshSkew = DefaultRefreshSkew
	}
	if h.cfg.LoginPath == "" {
		h.cfg.LoginPath = DefaultLoginPath
	}
	if h.cfg.LogoutPath == "" {
		h.cfg.LogoutPath = DefaultLogoutPath
	}
	h.cfg.DefaultReturnTo = SafeReturnTo(h.cfg.DefaultReturnTo, "/")
	h.postLogout = cfg.PostLogoutRedirectURL
	if h.postLogout == "" {
		h.postLogout = h.appOrigin + "/"
	}
	h.cookieName = cfg.CookieName
	if h.cookieName == "" {
		if !cfg.InsecureCookies && cfg.CookieDomain == "" && h.cookiePath == "/" {
			h.cookieName = "__Host-ssojet_session"
		} else {
			h.cookieName = "ssojet_session"
		}
	}
	if strings.HasPrefix(h.cookieName, "__Host-") && (cfg.InsecureCookies || cfg.CookieDomain != "" || h.cookiePath != "/") {
		return nil, errors.New("ssojethttp: a __Host- cookie must be Secure, host-only and on path /")
	}
	if strings.HasPrefix(h.cookieName, "__Secure-") && cfg.InsecureCookies {
		return nil, errors.New("ssojethttp: a __Secure- cookie must be Secure")
	}
	h.txName = h.cookieName + "_tx"
	return h, nil
}

// Mount registers the login, callback and logout handlers on mux, at
// LoginPath, the path of the client's RedirectURL, and LogoutPath.
func (h *Handler) Mount(mux *http.ServeMux) {
	callback, _ := url.Parse(h.client.RedirectURL())
	mux.Handle(h.cfg.LoginPath, h.Login())
	mux.Handle(callback.Path, h.Callback())
	mux.Handle(h.cfg.LogoutPath, h.Logout())
}

type txPayload struct {
	ssojet.Transaction
	ReturnTo string `json:"return_to"`
	Expires  int64  `json:"exp"`
}

const (
	purposeSession = "ssojet-session"
	purposeTx      = "ssojet-tx"
)

// ForwardedLoginParams are the query parameters Login passes on to SSOJet's
// authorization endpoint. Any other query parameter is ignored.
var ForwardedLoginParams = []string{"connection_id", "connection", "organization", "login_hint", "prompt"}

// Login starts a login and redirects to SSOJet. A "returnTo" query
// parameter, when it is a same-origin path, is where the user lands after
// the callback. The ForwardedLoginParams found in the query are passed on to
// SSOJet; nothing else is. opts are added to every authorization request;
// a forwarded query parameter of the same name takes precedence.
func (h *Handler) Login(opts ...ssojet.AuthOption) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		query := r.URL.Query()
		all := append([]ssojet.AuthOption(nil), opts...)
		for _, name := range ForwardedLoginParams {
			if v := query.Get(name); v != "" {
				all = append(all, ssojet.WithParam(name, v))
			}
		}
		req, err := h.client.AuthCodeURL(all...)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		payload, _ := json.Marshal(txPayload{
			Transaction: req.Transaction,
			ReturnTo:    SafeReturnTo(query.Get("returnTo"), h.cfg.DefaultReturnTo),
			Expires:     h.now().Add(TransactionTTL).Unix(),
		})
		sealed, err := h.sealer.seal(purposeTx, payload)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		http.SetCookie(w, h.cookie(h.txName, sealed, int(TransactionTTL/time.Second)))
		noStore(w)
		http.Redirect(w, r, req.URL, http.StatusFound)
	})
}

// Callback completes a login: it checks the transaction cookie and state,
// exchanges the code, verifies the ID token, creates a new session and
// redirects to the returnTo path given at login.
func (h *Handler) Callback() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		noStore(w)
		// The transaction is single use, whatever the outcome.
		raw, txErr := r.Cookie(h.txName)
		h.clearCookie(w, h.txName)

		q := r.URL.Query()
		if err := ssojet.CallbackError(q); err != nil {
			h.fail(w, r, err)
			return
		}
		if txErr != nil {
			h.fail(w, r, ErrNoTransaction)
			return
		}
		plain, err := h.sealer.open(purposeTx, raw.Value)
		var tx txPayload
		if err != nil || json.Unmarshal(plain, &tx) != nil || h.now().Unix() > tx.Expires {
			h.fail(w, r, ErrNoTransaction)
			return
		}
		tokens, err := h.client.Exchange(r.Context(), tx.Transaction, q.Get("state"), q.Get("code"))
		if err != nil {
			h.fail(w, r, err)
			return
		}
		// Always a brand-new session: never reuse an ID or CSRF token that
		// existed before authentication.
		now := h.now()
		s := &Session{
			ID:                newToken(),
			Claims:            tokens.Claims,
			AccessToken:       tokens.AccessToken,
			RefreshToken:      tokens.RefreshToken,
			IDToken:           tokens.IDToken,
			AccessTokenExpiry: tokens.Expiry,
			CSRFToken:         newToken(),
			CreatedAt:         now,
			ExpiresAt:         now.Add(h.cfg.SessionTTL),
		}
		if err := h.writeSession(w, r, s); err != nil {
			h.fail(w, r, err)
			return
		}
		http.Redirect(w, r, SafeReturnTo(tx.ReturnTo, h.cfg.DefaultReturnTo), http.StatusFound)
	})
}

// Logout ends the session. It accepts POST only, with the session's CSRF
// token in the "csrf_token" form field or the X-CSRF-Token header, and
// refuses cross-site requests. It then redirects to SSOJet's logout endpoint
// when SSOJet offers one, otherwise to the "returnTo" form or query value (a
// same-origin path) or DefaultReturnTo.
func (h *Handler) Logout() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		noStore(w)
		if !h.sameOrigin(r) {
			h.fail(w, r, ErrCSRF)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		s, err := h.readSession(r)
		if err == nil {
			token := r.Header.Get(CSRFHeader)
			if token == "" {
				token = r.PostFormValue(CSRFFormField)
			}
			if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRFToken)) != 1 {
				h.fail(w, r, ErrCSRF)
				return
			}
		}
		h.clearChunked(w, r, h.cookieName)
		h.clearCookie(w, h.txName)

		if s != nil {
			if u, ok := h.client.LogoutURL(h.postLogout, s.IDToken); ok {
				http.Redirect(w, r, u, http.StatusSeeOther)
				return
			}
		}
		http.Redirect(w, r, SafeReturnTo(r.FormValue("returnTo"), h.cfg.DefaultReturnTo), http.StatusSeeOther)
	})
}

// sameOrigin rejects requests a browser marks as cross-site. Requests
// without these headers (non-browser clients) still need the CSRF token.
func (h *Handler) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != h.appOrigin {
		return false
	}
	return true
}

type ctxKey struct{}

// SessionFromContext returns the session that LoadSession or RequireSession
// put in the request context.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(ctxKey{}).(*Session)
	return s, ok && s != nil
}

// LoadSession puts the request's session, if any, in the request context.
func (h *Handler) LoadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, err := h.Session(r); err == nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, s))
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSession lets requests with a valid session through, with the
// session in the context. Other requests get a redirect to LoginPath (for a
// browser navigation: GET or HEAD accepting HTML) or 401.
func (h *Handler) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := h.Session(r)
		if err != nil {
			noStore(w)
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				(strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Sec-Fetch-Mode") == "navigate") {
				http.Redirect(w, r, h.cfg.LoginPath+"?returnTo="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer realm="ssojet"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}` + "\n"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	})
}

// Session returns the request's session, from the context when middleware
// already loaded it, otherwise from the cookie. It returns ErrNoSession when
// there is none or it is invalid or expired.
func (h *Handler) Session(r *http.Request) (*Session, error) {
	if s, ok := SessionFromContext(r.Context()); ok {
		return s, nil
	}
	return h.readSession(r)
}

// CSRFToken returns the CSRF token to put in the logout form, or "" when
// the request has no session.
func (h *Handler) CSRFToken(r *http.Request) string {
	s, err := h.Session(r)
	if err != nil {
		return ""
	}
	return s.CSRFToken
}

// AccessToken returns the session's access token, refreshing it first when
// it expires within RefreshSkew; the refreshed session is written back to the
// cookie through w, so call it before writing the response body. A refresh
// the provider rejects ends the session and returns the provider's error.
func (h *Handler) AccessToken(w http.ResponseWriter, r *http.Request) (string, error) {
	s, err := h.Session(r)
	if err != nil {
		return "", err
	}
	if s.AccessTokenExpiry.IsZero() || h.now().Add(h.cfg.RefreshSkew).Before(s.AccessTokenExpiry) {
		return s.AccessToken, nil
	}
	sub := ""
	if s.Claims != nil {
		sub = s.Claims.Subject
	}
	tokens, err := h.client.Refresh(r.Context(), s.RefreshToken, sub)
	if err != nil {
		var oe *ssojet.OAuthError
		if errors.Is(err, ssojet.ErrNoRefreshToken) || errors.Is(err, ssojet.ErrSubjectMismatch) ||
			(errors.As(err, &oe) && oe.Code == "invalid_grant") {
			h.clearChunked(w, r, h.cookieName)
		}
		return "", err
	}
	updated := *s
	updated.AccessToken = tokens.AccessToken
	updated.AccessTokenExpiry = tokens.Expiry
	if tokens.RefreshToken != "" {
		updated.RefreshToken = tokens.RefreshToken
	}
	if tokens.IDToken != "" {
		updated.IDToken = tokens.IDToken
		updated.Claims = tokens.Claims
	}
	if err := h.writeSession(w, r, &updated); err != nil {
		return "", err
	}
	return updated.AccessToken, nil
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.cfg.ErrorHandler != nil {
		h.cfg.ErrorHandler(w, r, err)
		return
	}
	status, msg := http.StatusInternalServerError, "Sign-in failed. Please try again."
	var oe *ssojet.OAuthError
	switch {
	case errors.Is(err, ErrCSRF):
		status, msg = http.StatusForbidden, "Forbidden."
	case errors.Is(err, ErrNoTransaction), errors.Is(err, ssojet.ErrStateMismatch),
		errors.Is(err, ssojet.ErrMissingCode), errors.As(err, &oe) && oe.StatusCode == 0:
		status = http.StatusBadRequest
	case errors.Is(err, ssojet.ErrInvalidIDToken), errors.Is(err, ssojet.ErrNonceMismatch),
		errors.Is(err, ssojet.ErrMissingIDToken), errors.As(err, &oe):
		status = http.StatusBadGateway
	}
	http.Error(w, msg, status)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}
