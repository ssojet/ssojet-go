package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxResponseBody = 10 << 20

// path joins segments into a request path, escaping each one: an ID can
// never add a path segment, a query or a fragment.
func path(segments ...string) string {
	var b strings.Builder
	for _, s := range segments {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(s))
	}
	return b.String()
}

// requireIDs returns ErrMissingID when an ID is empty, and ErrInvalidID for
// "." and "..", which escaping leaves as they are and a proxy could resolve
// as path segments.
func requireIDs(ids ...string) error {
	for _, id := range ids {
		switch strings.TrimSpace(id) {
		case "":
			return ErrMissingID
		case ".", "..":
			return ErrInvalidID
		}
	}
	return nil
}

func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	}
	return false
}

// retryable reports whether err may succeed on a retry of method.
func retryable(err error, method string) bool {
	var e *APIError
	if errors.As(err, &e) {
		if e.Code == "rate_limited" {
			return true // the request was not processed
		}
		switch e.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return idempotent(method)
		case http.StatusInternalServerError:
			return idempotent(method)
		}
		return false
	}
	// Network errors: the request may or may not have arrived.
	return idempotent(method)
}

// backoff is the wait before retry n (0-based): exponential with jitter,
// within [MinRetryWait, MaxRetryWait], unless the server asked for more.
func (c *Client) backoff(n int, err error) time.Duration {
	var e *APIError
	if errors.As(err, &e) && e.RetryAfter > 0 {
		if e.RetryAfter > c.cfg.MaxRetryWait {
			return c.cfg.MaxRetryWait
		}
		return e.RetryAfter
	}
	d := c.cfg.MinRetryWait << uint(n)
	if d <= 0 || d > c.cfg.MaxRetryWait {
		d = c.cfg.MaxRetryWait
	}
	// Equal jitter: half fixed, half random, so concurrent clients spread out.
	half := d / 2
	return half + time.Duration(rand.Int63n(int64(half)+1))
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		if s < 0 {
			return 0
		}
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// do sends one API call, with retries, and decodes a 2xx JSON response into
// out (when not nil).
func (c *Client) do(ctx context.Context, method, p string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("management: encoding request: %w", err)
		}
	}
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	// Selects the project environment; must match the token's client.
	q.Set("client_id", c.cfg.ClientID)
	target := c.base + p + "?" + q.Encode()

	stale := ""
	renewed := false
	for attempt := 0; ; attempt++ {
		err := c.attempt(ctx, method, target, p, payload, out, &stale)
		if err == nil {
			return nil
		}
		var e *APIError
		// A token revoked or expired early: get a new one and retry once.
		if errors.As(err, &e) && e.StatusCode == http.StatusUnauthorized && e.Code != "rate_limited" && !renewed && stale != "" {
			renewed = true
			attempt--
			continue
		}
		stale = ""
		if attempt >= c.cfg.MaxRetries || !retryable(err, method) || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.sleep(c.backoff(attempt, err)):
		}
	}
}

// attempt sends the request once. On a 401 it leaves in *stale the token
// that was refused, so the caller can renew it.
func (c *Client) attempt(ctx context.Context, method, target, p string, payload []byte, out any, stale *string) error {
	token, err := c.tokens.token(ctx, *stale)
	if err != nil {
		return err
	}
	*stale = ""
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return fmt.Errorf("management: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if payload != nil {
		// SSOJet matches this header exactly: no charset parameter.
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("management: %s %s: %w", method, p, scrub(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("management: %s %s: reading response: %w", method, p, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := newAPIError(resp, data, method, p)
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), c.now())
		if resp.StatusCode == http.StatusUnauthorized {
			*stale = token
		}
		return e
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("management: %s %s: decoding response: %w", method, p, err)
	}
	return nil
}

// scrub drops the URL from a transport error: it is long and adds nothing.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
