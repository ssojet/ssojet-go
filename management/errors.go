package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// SSOJet error codes with a meaning of their own.
const (
	// errorCodeRateLimited: SSOJet may answer a rate limit with 401 and
	// this code rather than 429.
	errorCodeRateLimited = 1030
)

// ErrMissingID is returned, before any request, when a required ID is empty.
var ErrMissingID = errors.New("management: an ID argument is empty")

// ErrInvalidID is returned, before any request, for an ID that is "." or "..".
var ErrInvalidID = errors.New("management: an ID argument is not valid")

// APIError is an error response from the Management API. It never contains
// the client secret or the access token.
type APIError struct {
	// StatusCode is the HTTP status.
	StatusCode int
	// Code is the API's error string, e.g. "invalid_request", or
	// "rate_limited" or "last_owner" for those cases.
	Code string
	// ErrorCode is SSOJet's numeric error code, when sent.
	ErrorCode int
	// Description is the API's explanation, when sent.
	Description string
	// Method and Path identify the request (the path without query).
	Method string
	Path   string
	// RequestID is the X-Request-Id response header, when sent; quote it to
	// SSOJet support.
	RequestID string
	// RetryAfter is the delay the server asked for, when it did.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "management: %s %s: HTTP %d", e.Method, e.Path, e.StatusCode)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if e.Description != "" && e.Description != e.Code {
		b.WriteString(": " + e.Description)
	}
	if e.RequestID != "" {
		b.WriteString(" (request " + e.RequestID + ")")
	}
	return b.String()
}

// IsNotFound reports whether err is an APIError with status 404.
func IsNotFound(err error) bool { return hasStatus(err, http.StatusNotFound) }

// IsRateLimited reports whether err is a rate-limit APIError that outlasted
// the retries.
func IsRateLimited(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == "rate_limited"
}

func hasStatus(err error, status int) bool {
	var e *APIError
	return errors.As(err, &e) && e.StatusCode == status
}

const maxDescription = 512

func newAPIError(resp *http.Response, body []byte, method, path string) *APIError {
	e := &APIError{StatusCode: resp.StatusCode, Method: method, Path: path, RequestID: resp.Header.Get("X-Request-Id")}
	var wire struct {
		Error       any    `json:"error"`
		Description string `json:"error_description"`
		Message     string `json:"message"`
		ErrorCode   int    `json:"error_code"`
	}
	if json.Unmarshal(body, &wire) == nil {
		if s, ok := wire.Error.(string); ok {
			e.Code = s
		}
		e.Description = wire.Description
		if e.Description == "" {
			e.Description = wire.Message
		}
		e.ErrorCode = wire.ErrorCode
	} else if text := strings.TrimSpace(string(body)); text != "" && utf8.ValidString(text) {
		e.Description = text
	}
	if len(e.Description) > maxDescription {
		e.Description = truncate(e.Description, maxDescription) + "..."
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || e.ErrorCode == errorCodeRateLimited:
		e.Code = "rate_limited"
	case resp.StatusCode == http.StatusConflict && strings.Contains(strings.ToLower(e.Description), "last owner"):
		e.Code = "last_owner"
	case e.Code == "":
		e.Code = strings.ToLower(strings.ReplaceAll(http.StatusText(resp.StatusCode), " ", "_"))
	}
	return e
}

func truncate(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
