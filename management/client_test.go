package management

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewValidation(t *testing.T) {
	cases := map[string]Config{
		"no client id":   {ClientSecret: "s"},
		"no secret":      {ClientID: "c"},
		"http base":      {ClientID: "c", ClientSecret: "s", BaseURL: "http://api.example.com/api/v1"},
		"relative base":  {ClientID: "c", ClientSecret: "s", BaseURL: "/api/v1"},
		"base w/ query":  {ClientID: "c", ClientSecret: "s", BaseURL: "https://api.example.com/?a=b"},
		"base with user": {ClientID: "c", ClientSecret: "s", BaseURL: "https://u:p@api.example.com/"},
	}
	for name, cfg := range cases {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := New(Config{ClientID: "c", ClientSecret: "s", MaxRetries: -1, MinRetryWait: time.Second, MaxRetryWait: time.Millisecond, UserAgent: "myapp/1"})
	if err != nil {
		t.Fatal(err)
	}
	if c.base != DefaultBaseURL || c.cfg.Scope != DefaultScope || c.cfg.MaxRetries != 0 || c.cfg.MaxRetryWait != time.Second ||
		!strings.HasPrefix(c.userAgent, "myapp/1 ssojet-go/") {
		t.Fatalf("defaults: %+v", c.cfg)
	}
	for _, s := range []string{fmt.Sprint(c.cfg), fmt.Sprintf("%+v", c.cfg), fmt.Sprintf("%#v", c.cfg)} {
		if strings.Contains(s, `"s"`) || !strings.Contains(s, "REDACTED") {
			t.Fatalf("secret not redacted: %s", s)
		}
	}
}

func pages(t *testing.T, f *fakeAPI, bodies map[string]string) {
	f.handler = func(w http.ResponseWriter, r *http.Request, _ int) {
		body, ok := bodies[r.URL.Query().Get("cursor")]
		if !ok {
			t.Errorf("unexpected cursor %q", r.URL.Query().Get("cursor"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(body))
	}
}

func TestIteratorWalksAllPages(t *testing.T) {
	f := newFakeAPI(t)
	pages(t, f, map[string]string{
		"":   `{"users":[{"id":"1"},{"id":"2"}],"next_cursor":"c1"}`,
		"c1": `{"users":[{"id":"3"}],"next_cursor":"c2"}`,
		"c2": `{"users":[],"next_cursor":""}`, // empty last page
	})
	c := f.client(t)
	it := c.Users.All(context.Background(), &ListUsersParams{ListParams: ListParams{Limit: 2}})
	var ids []string
	for it.Next() {
		ids = append(ids, it.Current().ID)
	}
	if it.Err() != nil || strings.Join(ids, ",") != "1,2,3" || f.count() != 3 {
		t.Fatalf("ids=%v err=%v requests=%d", ids, it.Err(), f.count())
	}
	if it.Next() {
		t.Fatal("Next after the end")
	}
	if f.last().Query["limit"][0] != "2" {
		t.Fatal("limit not kept across pages")
	}
}

func TestIteratorSkipsEmptyMiddlePageAndStartsAtCursor(t *testing.T) {
	f := newFakeAPI(t)
	pages(t, f, map[string]string{
		"start": `{"tenants":[],"next_cursor":"c1"}`,
		"c1":    `{"tenants":[{"id":"t9"}]}`,
	})
	it := f.client(t).Tenants.All(context.Background(), &ListTenantsParams{ListParams: ListParams{Cursor: "start"}})
	n := 0
	for it.Next() {
		n++
	}
	if n != 1 || it.Err() != nil {
		t.Fatalf("n=%d err=%v", n, it.Err())
	}
}

func TestIteratorEmptyList(t *testing.T) {
	f := newFakeAPI(t)
	pages(t, f, map[string]string{"": `{"roles":[]}`})
	it := f.client(t).Roles.All(context.Background(), nil)
	if it.Next() || it.Err() != nil {
		t.Fatal("empty list")
	}
}

func TestIteratorStopsOnError(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 0 {
			_, _ = w.Write([]byte(`{"permissions":[{"id":"p1"}],"next_cursor":"c1"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden","error_description":"scope"}`))
	}
	it := f.client(t).Permissions.All(context.Background(), nil)
	n := 0
	for it.Next() {
		n++
	}
	var e *APIError
	if n != 1 || !errors.As(it.Err(), &e) || e.StatusCode != http.StatusForbidden {
		t.Fatalf("n=%d err=%v", n, it.Err())
	}
}

func TestIteratorDetectsCursorLoop(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = respond(http.StatusOK, `{"events":[{"id":"e"}],"next_cursor":"same"}`)
	it := f.client(t).Events.All(context.Background(), nil)
	n := 0
	for it.Next() {
		n++
	}
	if !errors.Is(it.Err(), errCursorLoop) || n != 2 {
		t.Fatalf("n=%d err=%v", n, it.Err())
	}
}

func TestEveryAllIterator(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = respond(http.StatusOK, `{}`)
	c := f.client(t)
	ctx := context.Background()
	for name, next := range map[string]func() (bool, error){
		"members": func() (bool, error) { it := c.Members.All(ctx, "t", &ListParams{Limit: 1}); return it.Next(), it.Err() },
		"invitations": func() (bool, error) {
			it := c.Invitations.All(ctx, "t", &ListInvitationsParams{Status: "pending"})
			return it.Next(), it.Err()
		},
		"directory users": func() (bool, error) {
			it := c.Directories.AllUsers(ctx, "t", "d", &ListParams{})
			return it.Next(), it.Err()
		},
		"events": func() (bool, error) {
			it := c.Events.All(ctx, &ListEventsParams{Names: []string{"x"}})
			return it.Next(), it.Err()
		},
		"users nil":       func() (bool, error) { it := c.Users.All(ctx, nil); return it.Next(), it.Err() },
		"tenants nil":     func() (bool, error) { it := c.Tenants.All(ctx, nil); return it.Next(), it.Err() },
		"members nil":     func() (bool, error) { it := c.Members.All(ctx, "t", nil); return it.Next(), it.Err() },
		"invitations nil": func() (bool, error) { it := c.Invitations.All(ctx, "t", nil); return it.Next(), it.Err() },
		"dir users nil":   func() (bool, error) { it := c.Directories.AllUsers(ctx, "t", "d", nil); return it.Next(), it.Err() },
		"roles":           func() (bool, error) { it := c.Roles.All(ctx, &ListParams{}); return it.Next(), it.Err() },
		"permissions":     func() (bool, error) { it := c.Permissions.All(ctx, &ListParams{}); return it.Next(), it.Err() },
	} {
		if ok, err := next(); ok || err != nil {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

func TestRetriesRateLimitHonoringRetryAfter(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = func(w http.ResponseWriter, r *http.Request, n int) {
		if n < 2 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"id":"t1"}`))
	}
	c := f.client(t, func(cfg *Config) { cfg.MaxRetryWait = time.Minute })
	var waits []time.Duration
	c.sleep = func(d time.Duration) <-chan time.Time {
		waits = append(waits, d)
		return time.After(0)
	}
	// POST is retried too: a rate-limited request was not processed.
	if _, err := c.Tenants.Create(context.Background(), CreateTenantParams{Name: "a", Domains: []string{"a.co"}}); err != nil {
		t.Fatal(err)
	}
	if f.count() != 3 || len(waits) != 2 || waits[0] != 2*time.Second || waits[1] != 2*time.Second {
		t.Fatalf("requests=%d waits=%v", f.count(), waits)
	}
}

func TestRetryAfterIsCappedAndHTTPDate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := parseRetryAfter(now.Add(90*time.Second).Format(http.TimeFormat), now); d != 90*time.Second {
		t.Fatalf("date: %v", d)
	}
	for _, v := range []string{"", "-1", "soon", now.Add(-time.Minute).Format(http.TimeFormat)} {
		if d := parseRetryAfter(v, now); d != 0 {
			t.Fatalf("%q: %v", v, d)
		}
	}
	f := newFakeAPI(t)
	c := f.client(t, func(cfg *Config) { cfg.MaxRetryWait = 3 * time.Second })
	if d := c.backoff(0, &APIError{RetryAfter: time.Hour}); d != 3*time.Second {
		t.Fatalf("cap: %v", d)
	}
	if d := c.backoff(0, &APIError{RetryAfter: time.Second}); d != time.Second {
		t.Fatalf("retry-after: %v", d)
	}
}

func TestBackoffGrowsWithJitter(t *testing.T) {
	c, _ := New(Config{ClientID: "c", ClientSecret: "s", MinRetryWait: 100 * time.Millisecond, MaxRetryWait: time.Second})
	for n, max := range []time.Duration{100, 200, 400, 800, 1000, 1000} {
		max *= time.Millisecond
		if n > 3 {
			max = time.Second
		}
		seen := map[time.Duration]bool{}
		for i := 0; i < 50; i++ {
			d := c.backoff(n, errors.New("network"))
			if d < max/2 || d > max {
				t.Fatalf("retry %d: %v outside [%v, %v]", n, d, max/2, max)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Fatalf("retry %d: no jitter", n)
		}
	}
	if d := c.backoff(70, errors.New("x")); d > time.Second || d < 500*time.Millisecond {
		t.Fatalf("overflow: %v", d)
	}
}

func TestRetryPolicyByStatusAndMethod(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		post    bool
		retried bool
	}{
		{"503 GET", 503, "", false, true},
		{"502 GET", 502, "", false, true},
		{"500 GET", 500, "", false, true},
		{"504 GET", 504, "", false, true},
		{"503 POST", 503, "", true, false},
		{"500 POST", 500, "", true, false},
		{"401 rate limit code", 401, `{"error":"too_many","error_code":1030}`, true, true},
		{"400", 400, `{"error":"invalid_request"}`, false, false},
		{"404", 404, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.handler = respond(tc.status, tc.body)
			c := f.client(t, func(cfg *Config) { cfg.MaxRetries = 2 })
			var err error
			if tc.post {
				_, err = c.Webhooks.Test(context.Background(), "w", "")
			} else {
				_, err = c.Webhooks.List(context.Background())
			}
			var e *APIError
			if !errors.As(err, &e) || e.StatusCode != tc.status {
				t.Fatalf("got %v", err)
			}
			want := 1
			if tc.retried {
				want = 3
			}
			if f.count() != want {
				t.Fatalf("%d requests, want %d", f.count(), want)
			}
		})
	}
}

func TestRateLimitedAfterRetries(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = respond(http.StatusTooManyRequests, `{"error":"slow_down"}`, "X-Request-Id", "req-1")
	c := f.client(t, func(cfg *Config) { cfg.MaxRetries = 1 })
	_, err := c.Users.List(context.Background(), nil)
	var e *APIError
	if !IsRateLimited(err) || !errors.As(err, &e) || e.RequestID != "req-1" || f.count() != 2 {
		t.Fatalf("got %v after %d requests", err, f.count())
	}
}

func TestNetworkErrorRetriedForIdempotentOnly(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 0 || r.Method == http.MethodPost {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		_, _ = w.Write([]byte(`{"id":"u1"}`))
	}
	c := f.client(t)
	if u, err := c.Users.Get(context.Background(), "u1"); err != nil || u.ID != "u1" {
		t.Fatalf("GET after a dropped connection: %v", err)
	}
	before := f.count()
	_, err := c.Users.Create(context.Background(), CreateUserParams{Email: "a@b.co"})
	if err == nil || f.count() != before+1 {
		t.Fatalf("POST must not be retried after a network error: %v, %d requests", err, f.count()-before)
	}
	if strings.Contains(err.Error(), testClientSecret) || strings.Contains(err.Error(), "tok-") {
		t.Fatalf("error leaks a secret: %v", err)
	}
}

func TestContextCancelledDuringBackoff(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = respond(http.StatusServiceUnavailable, "")
	c := f.client(t)
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(time.Duration) <-chan time.Time {
		cancel()
		return make(chan time.Time)
	}
	if _, err := c.Users.List(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestTokenIsCachedAndRefreshedEarly(t *testing.T) {
	f := newFakeAPI(t)
	f.tokenTTL = 600
	c := f.client(t)
	now := time.Now()
	c.now = func() time.Time { return now }
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := c.Webhooks.List(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokenCalls.Load() != 1 {
		t.Fatalf("%d token requests", f.tokenCalls.Load())
	}
	// 50s before expiry: inside the 60s margin, a new token is fetched.
	now = now.Add(550 * time.Second)
	if _, err := c.Webhooks.List(ctx); err != nil {
		t.Fatal(err)
	}
	if f.tokenCalls.Load() != 2 || f.last().Auth != "Bearer tok-2" {
		t.Fatalf("token not refreshed early: %d %s", f.tokenCalls.Load(), f.last().Auth)
	}
}

func TestShortTokenLifetimeUsesHalfAsMargin(t *testing.T) {
	f := newFakeAPI(t)
	f.tokenTTL = 40
	c := f.client(t)
	now := time.Now()
	c.now = func() time.Time { return now }
	_, _ = c.Webhooks.List(context.Background())
	now = now.Add(19 * time.Second)
	_, _ = c.Webhooks.List(context.Background())
	if f.tokenCalls.Load() != 1 {
		t.Fatal("refreshed too early")
	}
	now = now.Add(2 * time.Second)
	_, _ = c.Webhooks.List(context.Background())
	if f.tokenCalls.Load() != 2 {
		t.Fatal("not refreshed at half the lifetime")
	}
}

func TestConcurrentTokenFetchIsSingleFlight(t *testing.T) {
	f := newFakeAPI(t)
	f.tokenDelay = 50 * time.Millisecond
	c := f.client(t)
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Roles.List(context.Background(), nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := f.tokenCalls.Load(); n != 1 {
		t.Fatalf("%d token requests for 50 concurrent calls", n)
	}
}

func TestCallerCancelDoesNotBreakSharedTokenFetch(t *testing.T) {
	f := newFakeAPI(t)
	f.tokenDelay = 50 * time.Millisecond
	c := f.client(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		_, err := c.Roles.List(ctx, nil)
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if _, err := c.Roles.List(context.Background(), nil); err != nil {
		t.Fatalf("other callers must still get the token: %v", err)
	}
	if f.tokenCalls.Load() != 1 {
		t.Fatalf("%d token requests", f.tokenCalls.Load())
	}
}

func TestRevokedTokenIsRenewedOnce(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = func(w http.ResponseWriter, r *http.Request, n int) {
		if r.Header.Get("Authorization") == "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token","error_code":1028}`))
			return
		}
		_, _ = w.Write([]byte(`{"roles":[]}`))
	}
	c := f.client(t)
	if _, err := c.Roles.List(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if f.tokenCalls.Load() != 2 || f.count() != 2 {
		t.Fatalf("token requests %d, API requests %d", f.tokenCalls.Load(), f.count())
	}

	// A 401 that persists with a fresh token is returned after one renewal.
	f.handler = respond(http.StatusUnauthorized, `{"error":"invalid_token"}`)
	_, err := c.Roles.List(context.Background(), nil)
	var e *APIError
	if !errors.As(err, &e) || e.StatusCode != http.StatusUnauthorized || f.tokenCalls.Load() != 3 {
		t.Fatalf("got %v, %d token requests", err, f.tokenCalls.Load())
	}
}

func TestTokenEndpointErrors(t *testing.T) {
	f := newFakeAPI(t)
	c := f.client(t, func(cfg *Config) { cfg.ClientSecret = "wrong_secret_value" })
	_, err := c.Users.List(context.Background(), nil)
	var e *APIError
	if !errors.As(err, &e) || e.Path != "/oauth2/token" || e.StatusCode != http.StatusUnauthorized || e.ErrorCode != 1003 {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "wrong_secret_value") {
		t.Fatal("error leaks the client secret")
	}
	if f.tokenCalls.Load() != 1 {
		t.Fatal("bad credentials must not be retried")
	}

	f2 := newFakeAPI(t)
	f2.tokenStatus = []int{http.StatusServiceUnavailable}
	if _, err := f2.client(t).Users.List(context.Background(), nil); err != nil {
		t.Fatalf("transient token failure must be retried: %v", err)
	}
	if f2.tokenCalls.Load() != 2 {
		t.Fatalf("%d token requests", f2.tokenCalls.Load())
	}
}

func TestTokenResponseWithoutToken(t *testing.T) {
	srv := http.NewServeMux()
	srv.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"expires_in":10}`)) })
	ts := newServer(t, srv)
	c, _ := New(Config{ClientID: "c", ClientSecret: "s", BaseURL: ts, MaxRetries: -1})
	if _, err := c.Users.List(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "access_token") {
		t.Fatalf("got %v", err)
	}
}

func TestTokenWithoutExpiryDefaultsToAnHour(t *testing.T) {
	srv := http.NewServeMux()
	calls := 0
	srv.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
	})
	srv.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) })
	c, _ := New(Config{ClientID: "c", ClientSecret: "s", BaseURL: newServer(t, srv)})
	now := time.Now()
	c.now = func() time.Time { return now }
	_, _ = c.Users.List(context.Background(), nil)
	now = now.Add(58 * time.Minute)
	_, _ = c.Users.List(context.Background(), nil)
	if calls != 1 {
		t.Fatalf("%d token requests", calls)
	}
}

func newServer(t *testing.T, h http.Handler) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return "http://" + ln.Addr().String()
}

func TestAPIErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		check  func(*APIError) bool
	}{
		{"json", 400, `{"error":"invalid_request","error_description":"name is required","error_code":800}`,
			func(e *APIError) bool {
				return e.Code == "invalid_request" && e.Description == "name is required" && e.ErrorCode == 800 &&
					e.Error() == "management: DELETE /tenants/t/users: HTTP 400 invalid_request: name is required"
			}},
		{"message field", 422, `{"message":"bad"}`, func(e *APIError) bool { return e.Description == "bad" && e.Code == "unprocessable_entity" }},
		{"last owner", 409, `Cannot remove the last owner of the tenant`, func(e *APIError) bool { return e.Code == "last_owner" }},
		{"not found", 404, ``, func(e *APIError) bool { return e.Code == "not_found" && e.Description == "" }},
		{"long text", 500, strings.Repeat("é", 1000), func(e *APIError) bool {
			return len(e.Description) <= maxDescription+3 && strings.HasSuffix(e.Description, "...") && strings.HasPrefix(e.Description, "é")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.handler = respond(tc.status, tc.body)
			err := f.client(t, func(c *Config) { c.MaxRetries = -1 }).Members.Remove(context.Background(), "t", "u")
			var e *APIError
			if !errors.As(err, &e) || e.StatusCode != tc.status || e.Method != "DELETE" || e.Path != "/tenants/t/users" || !tc.check(e) {
				t.Fatalf("got %#v", err)
			}
			if IsNotFound(err) != (tc.status == 404) {
				t.Fatal("IsNotFound")
			}
		})
	}
}

func TestBadJSONResponse(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = respond(http.StatusOK, `{not json`)
	if _, err := f.client(t).Users.Get(context.Background(), "u"); err == nil || !strings.Contains(err.Error(), "decoding") {
		t.Fatalf("got %v", err)
	}
}

func TestRequestRequestIDInError(t *testing.T) {
	e := &APIError{StatusCode: 500, Code: "x", Description: "x", Method: "GET", Path: "/p", RequestID: "r1"}
	if e.Error() != "management: GET /p: HTTP 500 x (request r1)" {
		t.Fatal(e.Error())
	}
}
