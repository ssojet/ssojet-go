# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `ssojet`: OpenID Connect client. Discovery, authorization URLs with PKCE
  (S256), state and nonce, code exchange, ID token verification (signature,
  algorithm allow-list, issuer, audience, `azp`, expiry, nonce), JWKS key
  rotation with a bounded cache lifetime, refresh with subject check,
  userinfo and RP-initiated logout URLs.
- `ssojethttp`: net/http handlers for login, callback and logout, and
  `LoadSession` / `RequireSession` middleware. AES-256-GCM encrypted cookie
  session (HttpOnly, Secure, SameSite=Lax, `__Host-` prefix by default),
  key rotation, POST-only logout with CSRF token and cross-site checks,
  same-origin `returnTo` only, login forwards `connection_id`,
  `connection`, `organization`, `login_hint` and `prompt` (nothing else), a new session at every login, automatic
  access token refresh.
- `management`: Management API client. Users, tenants, members, member
  roles, invitations, roles, permissions, directories, admin portal,
  webhooks and events; cursor iterators; cached client-credentials token
  with single-flight renewal; retries with exponential backoff, jitter and
  `Retry-After`; typed `*APIError`.
- `webhook`: Standard Webhooks signature verification with replay window.
