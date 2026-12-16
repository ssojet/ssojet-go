# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it
privately through GitHub's private vulnerability reporting: the **Security**
tab of this repository, then **Report a vulnerability**.

Include the affected version, a description of the issue and, if possible,
steps to reproduce. We acknowledge reports within three business days and
keep you informed until a fix is released. We credit reporters who wish to
be credited.

## Supported versions

Security fixes are released for the latest minor version. Before 1.0, only
the latest release is supported.

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## How this SDK protects you

- **Login** (`ssojet`): authorization code flow with PKCE S256, a fresh
  256-bit state and nonce per login; state compared in constant time before
  any network call; ID tokens verified for signature, algorithm (asymmetric
  only: `none` and `HS*` are refused), issuer, audience, `azp`, expiry and
  nonce. Signing keys are refetched on rotation and dropped after
  `JWKSCacheTTL`, so a withdrawn key stops being trusted.
- **Sessions** (`ssojethttp`): AES-256-GCM authenticated encryption, with
  the cookie's purpose bound as additional data; HttpOnly, Secure,
  SameSite=Lax and the `__Host-` prefix by default; a new session ID and CSRF
  token at every login (no session fixation); logout by POST only, with the
  CSRF token and `Sec-Fetch-Site` / `Origin` checks; redirects confined to
  same-origin paths; responses marked `Cache-Control: no-store`.
- **Management API** (`management`): https only; every path segment
  escaped; the client secret and access tokens never appear in errors or in
  `%v` output of the configuration; non-idempotent requests are not retried
  after a server error, to avoid duplicates.
- **Webhooks** (`webhook`): HMAC-SHA256 compared in constant time, strict
  base64, five-minute replay window in both directions by default.

## Your part

- Generate the session key with a CSPRNG (`openssl rand -base64 32`), keep it
  out of source control, and rotate it with `PreviousSessionKeys`.
- Never send management credentials, access tokens, refresh tokens, admin
  portal links or invitation links to a browser other than the intended one.
- A management client can act on every tenant: check that the signed-in user
  may perform an action before performing it for them.
- Keep Go and this module up to date; run `govulncheck` in CI.
