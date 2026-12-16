package ssojethttp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ssojet/ssojet-go"
)

// Session is a signed-in user's session. It is stored encrypted in the
// session cookie; treat every token in it as a secret.
type Session struct {
	// ID is random and new at every login.
	ID string
	// Claims of the ID token from login (or the last refresh).
	Claims            *ssojet.Claims
	AccessToken       string
	RefreshToken      string
	IDToken           string
	AccessTokenExpiry time.Time
	// CSRFToken must accompany the logout request.
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type sessionPayload struct {
	Version      int            `json:"v"`
	ID           string         `json:"sid"`
	Claims       *ssojet.Claims `json:"claims"`
	AccessToken  string         `json:"at"`
	RefreshToken string         `json:"rt,omitempty"`
	IDToken      string         `json:"idt"`
	ATExpiry     int64          `json:"at_exp,omitempty"`
	CSRF         string         `json:"csrf"`
	Created      int64          `json:"iat"`
	Expires      int64          `json:"exp"`
}

func (h *Handler) writeSession(w http.ResponseWriter, r *http.Request, s *Session) error {
	p := sessionPayload{
		Version: 1, ID: s.ID, Claims: s.Claims, AccessToken: s.AccessToken, RefreshToken: s.RefreshToken,
		IDToken: s.IDToken, CSRF: s.CSRFToken, Created: s.CreatedAt.Unix(), Expires: s.ExpiresAt.Unix(),
	}
	if !s.AccessTokenExpiry.IsZero() {
		p.ATExpiry = s.AccessTokenExpiry.Unix()
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sealed, err := h.sealer.seal(purposeSession, b)
	if err != nil {
		return err
	}
	maxAge := int(s.ExpiresAt.Unix() - h.now().Unix())
	if maxAge <= 0 {
		maxAge = -1
	}
	return h.writeChunked(w, r, h.cookieName, sealed, maxAge)
}

func (h *Handler) readSession(r *http.Request) (*Session, error) {
	value := readChunked(r, h.cookieName)
	if value == "" {
		return nil, ErrNoSession
	}
	plain, err := h.sealer.open(purposeSession, value)
	if err != nil {
		return nil, ErrNoSession
	}
	var p sessionPayload
	if err := json.Unmarshal(plain, &p); err != nil || p.Version != 1 || p.Claims == nil {
		return nil, ErrNoSession
	}
	if h.now().Unix() >= p.Expires {
		return nil, ErrNoSession
	}
	// A session from another issuer (another SSOJet project sharing the key)
	// is not ours.
	if p.Claims.Issuer != h.client.Issuer() {
		return nil, ErrNoSession
	}
	s := &Session{
		ID: p.ID, Claims: p.Claims, AccessToken: p.AccessToken, RefreshToken: p.RefreshToken,
		IDToken: p.IDToken, CSRFToken: p.CSRF,
		CreatedAt: time.Unix(p.Created, 0), ExpiresAt: time.Unix(p.Expires, 0),
	}
	if p.ATExpiry != 0 {
		s.AccessTokenExpiry = time.Unix(p.ATExpiry, 0)
	}
	return s, nil
}

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("ssojethttp: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
