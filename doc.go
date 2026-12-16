// Package ssojet signs users in with SSOJet over OpenID Connect.
//
// A [Client] reads the provider's discovery document once, then builds
// authorization URLs (authorization code flow with PKCE S256, state and
// nonce), exchanges codes for tokens, verifies ID tokens against the
// provider's JWKS, refreshes tokens, reads userinfo and builds logout URLs.
//
// The client is safe for concurrent use. It keeps no per-user state: the
// [Transaction] returned with each authorization URL must be stored by the
// caller (encrypted, bound to the browser) until the callback arrives. Package
// ssojethttp does that with an encrypted cookie and is the easiest way to add
// login to a net/http application.
//
// Management API access (users, tenants, roles, webhooks...) is in package
// management; webhook signature verification is in package webhook.
package ssojet

// Version is the version of this SDK.
const Version = "0.1.0"
