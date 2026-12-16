// Package ssojethttp adds SSOJet login to a net/http application: login,
// callback and logout handlers, and middleware that loads or requires a
// session.
//
// The session lives in an encrypted, authenticated cookie (AES-256-GCM, key
// supplied by you), marked HttpOnly, Secure and SameSite=Lax. There is no
// server-side store. A login always creates a new session (new session ID and
// CSRF token), so a session planted before login is never reused. Logout
// accepts POST only, with the session's CSRF token, and rejects cross-site
// requests. Every post-login and post-logout destination is confined to a
// same-origin path.
//
// Any router that accepts an http.Handler or func(http.Handler) http.Handler
// works: chi and gorilla/mux directly, Gin through gin.WrapH and Echo through
// echo.WrapHandler and echo.WrapMiddleware.
package ssojethttp
