package webhook_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ssojet/ssojet-go/webhook"
)

const (
	secret = "test_secret_123"
	id     = "evt_01"
	ts     = "1700000000"
	body   = `{"event":"user.created","event_id":"evt_01","data":{"test":true},"created_at":"2023-11-14T22:13:20Z"}`
	sig    = "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I="
)

var at = time.Unix(1700000000, 0)

func headers(id, ts, sig string) http.Header {
	h := http.Header{}
	if id != "" {
		h.Set(webhook.HeaderID, id)
	}
	if ts != "" {
		h.Set(webhook.HeaderTimestamp, ts)
	}
	if sig != "" {
		h.Set(webhook.HeaderSignature, sig)
	}
	return h
}

func clock(t time.Time) webhook.Option { return webhook.WithNow(func() time.Time { return t }) }

func TestKnownAnswer(t *testing.T) {
	if got := webhook.Sign(secret, id, at, []byte(body)); got != sig {
		t.Fatalf("Sign = %s, want %s", got, sig)
	}
	ev, err := webhook.Verify([]byte(body), headers(id, ts, sig), secret, clock(at))
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID != id || ev.Type != "user.created" || ev.EventID != "evt_01" || string(ev.Data) != `{"test":true}` ||
		!ev.CreatedAt.Equal(at) || !ev.Timestamp.Equal(at) {
		t.Fatalf("%+v", ev)
	}
}

func TestMultipleSignatures(t *testing.T) {
	// Other versions and stale secrets are skipped; one v1 match is enough.
	h := headers(id, ts, "v2,AAAA v1,bm90LXRoZS1zaWc= garbage v1,!!! "+sig)
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at)); err != nil {
		t.Fatal(err)
	}
	h = headers(id, ts, "v1a,"+sig[3:])
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at)); !errors.Is(err, webhook.ErrInvalidSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestTampering(t *testing.T) {
	cases := map[string]struct {
		body, id, ts, sig, secret string
	}{
		"body":      {body + " ", id, ts, sig, secret},
		"id":        {body, "evt_02", ts, sig, secret},
		"timestamp": {body, id, "1700000001", sig, secret},
		"secret":    {body, id, ts, sig, "test_secret_124"},
		"signature": {body, id, ts, "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4J=", secret},
		"base64url": {body, id, ts, "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I", secret},
		"hex":       {body, id, ts, "v1,200f6829f63d444f4b630c257978f7da", secret},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := webhook.Verify([]byte(tc.body), headers(tc.id, tc.ts, tc.sig), tc.secret, clock(at.Add(time.Second)))
			if !errors.Is(err, webhook.ErrInvalidSignature) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestTolerance(t *testing.T) {
	h := headers(id, ts, sig)
	for _, d := range []time.Duration{-5 * time.Minute, 5 * time.Minute, 0} {
		if _, err := webhook.Verify([]byte(body), h, secret, clock(at.Add(d))); err != nil {
			t.Fatalf("now %+v: %v", d, err)
		}
	}
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at.Add(5*time.Minute+time.Second))); !errors.Is(err, webhook.ErrTimestampTooOld) {
		t.Fatalf("got %v", err)
	}
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at.Add(-5*time.Minute-time.Second))); !errors.Is(err, webhook.ErrTimestampTooNew) {
		t.Fatalf("got %v", err)
	}
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at.Add(time.Hour)), webhook.WithTolerance(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at.Add(time.Hour)), webhook.WithTolerance(0)); !errors.Is(err, webhook.ErrTimestampTooOld) {
		t.Fatal("a zero tolerance must keep the default")
	}
	// The default clock is the real one: a 2023 delivery is stale.
	if _, err := webhook.Verify([]byte(body), h, secret); !errors.Is(err, webhook.ErrTimestampTooOld) {
		t.Fatalf("got %v", err)
	}
}

func TestBadInput(t *testing.T) {
	cases := []struct {
		name   string
		h      http.Header
		secret string
		body   string
		want   error
	}{
		{"no secret", headers(id, ts, sig), "", body, webhook.ErrMissingSecret},
		{"no id", headers("", ts, sig), secret, body, webhook.ErrMissingHeaders},
		{"no timestamp", headers(id, "", sig), secret, body, webhook.ErrMissingHeaders},
		{"no signature", headers(id, ts, ""), secret, body, webhook.ErrMissingHeaders},
		{"timestamp in ms", headers(id, "1700000000000", sig), secret, body, webhook.ErrTimestampTooNew},
		{"timestamp not a number", headers(id, "soon", sig), secret, body, webhook.ErrInvalidTimestamp},
		{"signed garbage", headers(id, ts, webhook.Sign(secret, id, at, []byte("not json"))), secret, "not json", webhook.ErrInvalidPayload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := webhook.Verify([]byte(tc.body), tc.h, tc.secret, clock(at)); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestLegacyHeaderIgnored(t *testing.T) {
	h := http.Header{}
	h.Set("ssojet-signature", "ABCDEF")
	h.Set("ssojet-timestamp", ts)
	if _, err := webhook.Verify([]byte(body), h, secret, clock(at)); !errors.Is(err, webhook.ErrMissingHeaders) {
		t.Fatalf("got %v", err)
	}
}
