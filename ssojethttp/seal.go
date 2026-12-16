package ssojethttp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// KeySize is the size of a session key: AES-256.
const KeySize = 32

const sealPrefix = "v1."

var errUnseal = errors.New("ssojethttp: cookie could not be decrypted")

// sealer encrypts and authenticates cookie values with AES-256-GCM. The first
// key encrypts; every key is tried to decrypt, so keys can be rotated by
// adding a new key in front and dropping the old one later.
type sealer struct {
	aeads []cipher.AEAD
}

func newSealer(keys [][]byte) (*sealer, error) {
	if len(keys) == 0 {
		return nil, errors.New("ssojethttp: a session key is required")
	}
	s := &sealer{}
	for _, k := range keys {
		if len(k) != KeySize {
			return nil, errors.New("ssojethttp: each session key must be exactly 32 bytes")
		}
		if degenerate(k) {
			return nil, errors.New("ssojethttp: session key is not random (one repeated byte)")
		}
		block, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		s.aeads = append(s.aeads, aead)
	}
	return s, nil
}

func degenerate(k []byte) bool {
	for _, b := range k[1:] {
		if b != k[0] {
			return false
		}
	}
	return true
}

// seal encrypts plaintext. purpose is bound as additional data, so a value
// sealed for one cookie cannot be replayed as another.
func (s *sealer) seal(purpose string, plaintext []byte) (string, error) {
	aead := s.aeads[0]
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := aead.Seal(nonce, nonce, plaintext, []byte(purpose))
	return sealPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *sealer) open(purpose, value string) ([]byte, error) {
	if !strings.HasPrefix(value, sealPrefix) {
		return nil, errUnseal
	}
	raw, err := base64.RawURLEncoding.DecodeString(value[len(sealPrefix):])
	if err != nil {
		return nil, errUnseal
	}
	for _, aead := range s.aeads {
		if len(raw) < aead.NonceSize()+aead.Overhead() {
			return nil, errUnseal
		}
		nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
		if pt, err := aead.Open(nil, nonce, ct, []byte(purpose)); err == nil {
			return pt, nil
		}
	}
	return nil, errUnseal
}

// DecodeKey decodes a 32-byte session key written as 64 hex characters or as
// standard or URL-safe base64 (padded or not), the forms "openssl rand -hex 32"
// and "openssl rand -base64 32" print.
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 2*KeySize {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, errors.New("ssojethttp: session key must be 32 bytes as 64 hex characters or base64")
}
