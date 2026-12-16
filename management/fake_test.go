package management

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testClientID     = "m2m_client"
	testClientSecret = "m2m_secret_do_not_leak"
)

type recorded struct {
	Method      string
	Path        string // escaped, without the /api/v1 prefix
	Query       map[string][]string
	Body        map[string]any
	ContentType string
	Auth        string
	UserAgent   string
}

// fakeAPI is an in-process Management API.
type fakeAPI struct {
	t      *testing.T
	server *httptest.Server

	tokenCalls  atomic.Int32
	tokenDelay  time.Duration
	tokenTTL    int
	tokenStatus []int // statuses to answer token requests with, in order, before succeeding

	mu       sync.Mutex
	requests []recorded
	// handler answers API calls; default 200 {}.
	handler func(w http.ResponseWriter, r *http.Request, n int)
	calls   int
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{t: t, tokenTTL: 3600}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAPI) client(t *testing.T, mutate ...func(*Config)) *Client {
	cfg := Config{
		ClientID: testClientID, ClientSecret: testClientSecret, BaseURL: f.server.URL + "/api/v1/",
		MinRetryWait: time.Millisecond, MaxRetryWait: 5 * time.Millisecond,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.EscapedPath(), "/api/v1/") {
		http.NotFound(w, r)
		return
	}
	p := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1")
	raw, _ := io.ReadAll(r.Body)
	if p == "/oauth2/token" {
		f.token(w, r, raw)
		return
	}
	rec := recorded{
		Method: r.Method, Path: p, Query: r.URL.Query(), ContentType: r.Header.Get("Content-Type"),
		Auth: r.Header.Get("Authorization"), UserAgent: r.Header.Get("User-Agent"),
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &rec.Body); err != nil {
			f.t.Errorf("request body is not JSON: %s", raw)
		}
	}
	f.mu.Lock()
	f.requests = append(f.requests, rec)
	n := f.calls
	f.calls++
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		h(w, r, n)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (f *fakeAPI) token(w http.ResponseWriter, r *http.Request, raw []byte) {
	n := int(f.tokenCalls.Add(1))
	if f.tokenDelay > 0 {
		time.Sleep(f.tokenDelay)
	}
	if n <= len(f.tokenStatus) {
		w.WriteHeader(f.tokenStatus[n-1])
		_, _ = w.Write([]byte(`{"error":"server_error","error_description":"try later"}`))
		return
	}
	var body map[string]string
	if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &body) != nil ||
		body["grant_type"] != "client_credentials" || body["client_id"] != testClientID || body["client_secret"] != testClientSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad credentials","error_code":1003}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"tok-` + strconv.Itoa(n) + `","token_type":"Bearer","expires_in":` + strconv.Itoa(f.tokenTTL) + `,"scope":"` + body["scope"] + `"}`))
}

func (f *fakeAPI) last() recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		f.t.Fatal("no request recorded")
	}
	return f.requests[len(f.requests)-1]
}

func (f *fakeAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func respond(status int, body string, headers ...string) func(http.ResponseWriter, *http.Request, int) {
	return func(w http.ResponseWriter, _ *http.Request, _ int) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}
