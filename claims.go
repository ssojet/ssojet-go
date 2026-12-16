package ssojet

import (
	"encoding/json"
	"errors"
	"time"
)

// Claims are the claims of a verified ID token.
//
// The common claims are fields; Decode reads any other claim (for example
// SSOJet's "tenants") into a struct of your own. Claims marshal to and from
// the token's original JSON, so they can be stored and restored unchanged.
type Claims struct {
	Issuer          string
	Subject         string
	Audience        []string
	Expiry          time.Time
	IssuedAt        time.Time
	Nonce           string
	AuthorizedParty string
	Email           string
	EmailVerified   bool
	Name            string
	GivenName       string
	FamilyName      string
	Picture         string

	raw json.RawMessage
}

type wireClaims struct {
	Issuer          string          `json:"iss"`
	Subject         string          `json:"sub"`
	Audience        json.RawMessage `json:"aud"`
	Expiry          *json.Number    `json:"exp"`
	IssuedAt        *json.Number    `json:"iat"`
	Nonce           string          `json:"nonce"`
	AuthorizedParty string          `json:"azp"`
	Email           string          `json:"email"`
	EmailVerified   json.RawMessage `json:"email_verified"`
	Name            string          `json:"name"`
	GivenName       string          `json:"given_name"`
	FamilyName      string          `json:"family_name"`
	Picture         string          `json:"picture"`
}

// UnmarshalJSON parses the claims of a token payload and keeps the original
// JSON for Decode.
func (c *Claims) UnmarshalJSON(b []byte) error {
	var w wireClaims
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	aud, err := parseAudience(w.Audience)
	if err != nil {
		return err
	}
	*c = Claims{
		Issuer:          w.Issuer,
		Subject:         w.Subject,
		Audience:        aud,
		Expiry:          numericDate(w.Expiry),
		IssuedAt:        numericDate(w.IssuedAt),
		Nonce:           w.Nonce,
		AuthorizedParty: w.AuthorizedParty,
		Email:           w.Email,
		EmailVerified:   parseBool(w.EmailVerified),
		Name:            w.Name,
		GivenName:       w.GivenName,
		FamilyName:      w.FamilyName,
		Picture:         w.Picture,
		raw:             append(json.RawMessage(nil), b...),
	}
	return nil
}

// MarshalJSON returns the token's original claims JSON.
func (c Claims) MarshalJSON() ([]byte, error) {
	if len(c.raw) == 0 {
		return []byte("{}"), nil
	}
	return c.raw, nil
}

// Decode unmarshals the full set of claims into v.
func (c *Claims) Decode(v any) error {
	if len(c.raw) == 0 {
		return errors.New("ssojet: no claims to decode")
	}
	return json.Unmarshal(c.raw, v)
}

func parseAudience(b json.RawMessage) ([]string, error) {
	if len(b) == 0 || string(b) == "null" {
		return nil, nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return nil, errors.New("ssojet: aud claim is neither a string nor an array of strings")
	}
	return many, nil
}

func numericDate(n *json.Number) time.Time {
	if n == nil {
		return time.Time{}
	}
	f, err := n.Float64()
	if err != nil {
		return time.Time{}
	}
	return time.Unix(int64(f), 0).UTC()
}

// parseBool accepts true and "true": some providers send email_verified as a string.
func parseBool(b json.RawMessage) bool {
	s := string(b)
	return s == "true" || s == `"true"`
}
