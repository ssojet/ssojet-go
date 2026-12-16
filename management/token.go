package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	tokenPath          = "/oauth2/token"
	tokenRefreshMargin = 60 * time.Second
	defaultTokenTTL    = time.Hour
	tokenFetchTimeout  = 30 * time.Second
)

// tokenSource caches the client-credentials access token. Concurrent callers
// that need a new token share one request.
type tokenSource struct {
	c *Client

	mu        sync.Mutex
	value     string
	refreshAt time.Time
	inflight  *tokenCall
}

type tokenCall struct {
	done  chan struct{}
	value string
	err   error
}

// token returns a valid token. stale, when not empty, is a token the API
// just refused: it is not returned again.
func (s *tokenSource) token(ctx context.Context, stale string) (string, error) {
	s.mu.Lock()
	if s.value != "" && s.value != stale && s.c.now().Before(s.refreshAt) {
		v := s.value
		s.mu.Unlock()
		return v, nil
	}
	call := s.inflight
	if call == nil {
		call = &tokenCall{done: make(chan struct{})}
		s.inflight = call
		// The fetch is not tied to this caller's context: other callers wait
		// on it too.
		go s.fetch(call)
	}
	s.mu.Unlock()

	select {
	case <-call.done:
		return call.value, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *tokenSource) fetch(call *tokenCall) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenFetchTimeout)
	defer cancel()
	value, ttl, err := s.request(ctx)

	s.mu.Lock()
	if err == nil {
		margin := tokenRefreshMargin
		if ttl/2 < margin {
			margin = ttl / 2
		}
		s.value = value
		s.refreshAt = s.c.now().Add(ttl - margin)
	} else {
		s.value = ""
	}
	s.inflight = nil
	s.mu.Unlock()

	call.value, call.err = value, err
	close(call.done)
}

func (s *tokenSource) request(ctx context.Context) (string, time.Duration, error) {
	c := s.c
	body, _ := json.Marshal(map[string]string{
		"grant_type":    "client_credentials",
		"client_id":     c.cfg.ClientID,
		"client_secret": c.cfg.ClientSecret,
		"scope":         c.cfg.Scope,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+tokenPath, bytes.NewReader(body))
	if err != nil {
		return "", 0, fmt.Errorf("management: token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("management: token request: %w", scrub(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return "", 0, fmt.Errorf("management: token request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		e := newAPIError(resp, data, http.MethodPost, tokenPath)
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), c.now())
		return "", 0, e
	}
	var tok struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(data, &tok); err != nil || tok.AccessToken == "" {
		return "", 0, errors.New("management: token response has no access_token")
	}
	ttl := time.Duration(tok.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = defaultTokenTTL
	}
	return tok.AccessToken, ttl, nil
}
