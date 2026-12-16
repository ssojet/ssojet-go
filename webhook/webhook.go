// Package webhook verifies SSOJet webhook deliveries.
//
// SSOJet signs every delivery to an endpoint that has a signing secret with
// the Standard Webhooks scheme (https://www.standardwebhooks.com):
//
//	webhook-id:        the delivery's event ID
//	webhook-timestamp: Unix seconds
//	webhook-signature: "v1,<base64 HMAC-SHA256>", space-separated when several
//
// The signed content is id + "." + timestamp + "." + body, keyed with the
// signing secret's bytes exactly as the dashboard shows it. Verify checks the
// signature in constant time and refuses timestamps outside a tolerance
// window, so a captured delivery cannot be replayed later.
//
// Pass Verify the raw request body, before any JSON decoding: re-encoded JSON
// does not match the signature.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Header names of the Standard Webhooks scheme.
const (
	HeaderID        = "webhook-id"
	HeaderTimestamp = "webhook-timestamp"
	HeaderSignature = "webhook-signature"
)

// DefaultTolerance is how far a delivery's timestamp may be from now, in
// either direction.
const DefaultTolerance = 5 * time.Minute

// Errors returned by Verify. Compare with errors.Is.
var (
	ErrMissingSecret    = errors.New("webhook: signing secret is empty")
	ErrMissingHeaders   = errors.New("webhook: missing webhook-id, webhook-timestamp or webhook-signature header")
	ErrInvalidTimestamp = errors.New("webhook: webhook-timestamp is not a Unix time")
	ErrTimestampTooOld  = errors.New("webhook: timestamp is too old")
	ErrTimestampTooNew  = errors.New("webhook: timestamp is too far in the future")
	ErrInvalidSignature = errors.New("webhook: no matching signature")
	ErrInvalidPayload   = errors.New("webhook: payload is not a valid event")
)

// Event is a verified webhook delivery.
type Event struct {
	// ID is the webhook-id header: unique per event, stable across retries.
	// Use it to ignore duplicate deliveries.
	ID string `json:"-"`
	// Timestamp is the signed webhook-timestamp.
	Timestamp time.Time `json:"-"`

	// Type is the event name, e.g. "user.created".
	Type string `json:"event"`
	// EventID is the event's ID in the body.
	EventID string `json:"event_id"`
	// Data is the event's object, to unmarshal into your own type.
	Data json.RawMessage `json:"data"`
	// CreatedAt is when the event happened.
	CreatedAt time.Time `json:"created_at"`
}

type options struct {
	tolerance time.Duration
	now       func() time.Time
}

// Option configures Verify.
type Option func(*options)

// WithTolerance sets how far the timestamp may be from now, in either
// direction. Default DefaultTolerance. Values of zero or less are ignored.
func WithTolerance(d time.Duration) Option {
	return func(o *options) {
		if d > 0 {
			o.tolerance = d
		}
	}
}

// WithNow sets the clock. For tests.
func WithNow(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

// Verify checks a delivery's signature and timestamp and returns its event.
// payload is the raw request body, header the request headers and secret the
// endpoint's signing secret.
func Verify(payload []byte, header http.Header, secret string, opts ...Option) (Event, error) {
	o := options{tolerance: DefaultTolerance, now: time.Now}
	for _, opt := range opts {
		opt(&o)
	}
	if secret == "" {
		return Event{}, ErrMissingSecret
	}
	id := header.Get(HeaderID)
	ts := header.Get(HeaderTimestamp)
	sigs := header.Get(HeaderSignature)
	if id == "" || ts == "" || sigs == "" {
		return Event{}, ErrMissingHeaders
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return Event{}, ErrInvalidTimestamp
	}
	at := time.Unix(sec, 0)
	now := o.now()
	if now.Sub(at) > o.tolerance {
		return Event{}, ErrTimestampTooOld
	}
	if at.Sub(now) > o.tolerance {
		return Event{}, ErrTimestampTooNew
	}

	expected := sign(secret, id, ts, payload)
	matched := false
	for _, s := range strings.Fields(sigs) {
		version, value, ok := strings.Cut(s, ",")
		if !ok || version != "v1" {
			continue
		}
		got, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil {
			continue
		}
		if hmac.Equal(got, expected) {
			matched = true
		}
	}
	if !matched {
		return Event{}, ErrInvalidSignature
	}

	var ev Event
	if err := json.Unmarshal(payload, &ev); err != nil {
		return Event{}, ErrInvalidPayload
	}
	ev.ID = id
	ev.Timestamp = at
	return ev, nil
}

// Sign returns the webhook-signature header value for a delivery: useful to
// test your own webhook handler.
func Sign(secret, id string, timestamp time.Time, payload []byte) string {
	ts := strconv.FormatInt(timestamp.Unix(), 10)
	return "v1," + base64.StdEncoding.EncodeToString(sign(secret, id, ts, payload))
}

func sign(secret, id, timestamp string, payload []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(id))
	m.Write([]byte{'.'})
	m.Write([]byte(timestamp))
	m.Write([]byte{'.'})
	m.Write(payload)
	return m.Sum(nil)
}
