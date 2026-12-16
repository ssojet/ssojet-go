package ssojethttp

import (
	"net/url"
	"strings"
)

const maxReturnToLength = 2048

// SafeReturnTo returns target when it is a path on this site, and fallback
// otherwise. Absolute URLs, scheme-relative "//host" and "/\host" forms,
// control characters and over-long values are refused, so the result can be
// used as a redirect target without creating an open redirect.
func SafeReturnTo(target, fallback string) string {
	if target == "" || len(target) > maxReturnToLength || target[0] != '/' {
		return fallback
	}
	if len(target) > 1 && (target[1] == '/' || target[1] == '\\') {
		return fallback
	}
	for i := 0; i < len(target); i++ {
		if c := target[i]; c < 0x20 || c == 0x7f {
			return fallback
		}
	}
	// Browsers treat a backslash as a slash in the authority position, and
	// some decode %5C or %2F before redirecting: refuse them up front.
	lower := strings.ToLower(target)
	if strings.Contains(target, "\\") || strings.HasPrefix(lower, "/%2f") || strings.HasPrefix(lower, "/%5c") {
		return fallback
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return fallback
	}
	return target
}
