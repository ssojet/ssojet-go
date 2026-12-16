package ssojet

import (
	"errors"
	"fmt"
)

// Sentinel errors. Compare with errors.Is.
var (
	// ErrInvalidConfig reports a Config that cannot be used.
	ErrInvalidConfig = errors.New("ssojet: invalid configuration")
	// ErrStateMismatch means the state returned to the callback is not the
	// one sent with the authorization request: the callback may be forged.
	ErrStateMismatch = errors.New("ssojet: state does not match the authorization request")
	// ErrMissingCode means the callback carried no authorization code.
	ErrMissingCode = errors.New("ssojet: callback has no authorization code")
	// ErrMissingIDToken means the token response carried no id_token. Check
	// that the "openid" scope is requested.
	ErrMissingIDToken = errors.New("ssojet: token response has no id_token")
	// ErrInvalidIDToken wraps every ID token verification failure: signature,
	// algorithm, issuer, audience, expiry or a missing claim.
	ErrInvalidIDToken = errors.New("ssojet: invalid ID token")
	// ErrIDTokenExpired is returned, together with ErrInvalidIDToken, for an
	// ID token past its expiry.
	ErrIDTokenExpired = errors.New("ssojet: ID token expired")
	// ErrNonceMismatch means the ID token's nonce is not the one sent with
	// the authorization request: the token may be replayed.
	ErrNonceMismatch = errors.New("ssojet: ID token nonce does not match the authorization request")
	// ErrNoRefreshToken means a refresh was asked for without a refresh
	// token. Request the "offline_access" scope to receive one.
	ErrNoRefreshToken = errors.New("ssojet: no refresh token")
	// ErrSubjectMismatch means a refreshed ID token names a different user
	// than the one the session belongs to.
	ErrSubjectMismatch = errors.New("ssojet: refreshed ID token names a different subject")
)

// OAuthError is an error response from the authorization server, either on
// the callback (?error=...) or from the token endpoint.
//
// Code and Description come from the provider or, on the callback, from the
// query string, which anyone can craft: escape them before showing them.
type OAuthError struct {
	// StatusCode is the HTTP status of a token endpoint error; 0 on a callback.
	StatusCode  int
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	msg := "ssojet: authorization server returned " + e.Code
	if e.StatusCode != 0 {
		msg = fmt.Sprintf("ssojet: token endpoint returned HTTP %d %s", e.StatusCode, e.Code)
	}
	if e.Description != "" {
		msg += ": " + e.Description
	}
	return msg
}
