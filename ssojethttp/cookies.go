package ssojethttp

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// maxCookieValue keeps each cookie, with its name and attributes, below the
// 4096-byte limit browsers apply.
const maxCookieValue = 3800

// maxChunks bounds a session cookie split across several cookies.
const maxChunks = 8

var errSessionTooLarge = errors.New("ssojethttp: session does not fit in cookies")

func (h *Handler) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     h.cookiePath,
		Domain:   h.cfg.CookieDomain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !h.cfg.InsecureCookies,
		SameSite: http.SameSiteLaxMode,
	}
}

func (h *Handler) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, h.cookie(name, "", -1))
}

// readChunked reads a value stored under name, or under name.0, name.1, ...
// when it was too large for one cookie.
func readChunked(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	var b strings.Builder
	for i := 0; i < maxChunks; i++ {
		c, err := r.Cookie(name + "." + strconv.Itoa(i))
		if err != nil {
			break
		}
		b.WriteString(c.Value)
	}
	return b.String()
}

// writeChunked stores value under name (or chunks of it), and clears the
// cookies of a previous value that are no longer needed.
func (h *Handler) writeChunked(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) error {
	if len(value) <= maxCookieValue {
		http.SetCookie(w, h.cookie(name, value, maxAge))
		h.clearChunks(w, r, name, 0)
		return nil
	}
	n := (len(value) + maxCookieValue - 1) / maxCookieValue
	if n > maxChunks {
		return errSessionTooLarge
	}
	for i := 0; i < n; i++ {
		end := (i + 1) * maxCookieValue
		if end > len(value) {
			end = len(value)
		}
		http.SetCookie(w, h.cookie(name+"."+strconv.Itoa(i), value[i*maxCookieValue:end], maxAge))
	}
	if _, err := r.Cookie(name); err == nil {
		h.clearCookie(w, name)
	}
	h.clearChunks(w, r, name, n)
	return nil
}

// clearChunks clears name.from ... that the browser sent.
func (h *Handler) clearChunks(w http.ResponseWriter, r *http.Request, name string, from int) {
	for i := from; i < maxChunks; i++ {
		if _, err := r.Cookie(name + "." + strconv.Itoa(i)); err == nil {
			h.clearCookie(w, name+"."+strconv.Itoa(i))
		}
	}
}

func (h *Handler) clearChunked(w http.ResponseWriter, r *http.Request, name string) {
	h.clearCookie(w, name)
	h.clearChunks(w, r, name, 0)
}
