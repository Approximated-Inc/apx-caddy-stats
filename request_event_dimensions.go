package apxstats

import (
	"net"
	"net/http"
	"strings"
	"unicode/utf8"
)

// securityClientIP returns the PROXY-decoded real client IP from
// r.RemoteAddr (the connection's remote address, which Caddy's
// PROXY-protocol listener rewrites to the real client). Host only
// (port stripped). This is the authoritative security IP (matches the
// L4 recorder + coraza), NOT XFF — never trust forwarded headers here.
func securityClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// No port (or unparseable) — use RemoteAddr as-is.
		host = r.RemoteAddr
	}
	// Canonicalize to a clean IP string Phoenix normalize_ip/1 accepts.
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return trimSpace(host)
}

// forwardedIP returns the CLAIMED end-user IP for CDN-fronted vhosts:
// CF-Connecting-IP if present+parseable, else the rightmost
// X-Forwarded-For entry if parseable, else "::". Informational only
// (spoofable for the generic XFF path).
func forwardedIP(r *http.Request) string {
	if cf := trimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		if ip := net.ParseIP(cf); ip != nil {
			return ip.String()
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// Rightmost entry = the IP added by the closest trusted hop.
		var last string
		if i := lastIndexByte(xff, ','); i >= 0 {
			last = trimSpace(xff[i+1:])
		} else {
			last = trimSpace(xff)
		}
		if ip := net.ParseIP(last); ip != nil {
			return ip.String()
		}
	}
	return "::"
}

// frontProxy classifies the fronting proxy by header PRESENCE only
// (no value parsing): "cloudflare" if CF-Connecting-IP or CF-Ray
// present; "forwarded" if X-Forwarded-For or X-Real-IP present; else
// "". Analytics label only.
func frontProxy(r *http.Request) string {
	if r.Header.Get("CF-Connecting-IP") != "" || r.Header.Get("CF-Ray") != "" {
		return "cloudflare"
	}
	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
		return "forwarded"
	}
	return ""
}

// capPath strips the query (and fragment) from a raw request path, then
// returns an OWNED copy truncated to <=1024 bytes UTF-8-safe. pathBucket
// already strips the query itself, so this is for the raw `path` field.
// The fragment is almost never present in a request-line path, but
// trimmed defensively.
//
// Always a copy (ownedText): r.URL.Path is typically a slice of the request
// line, and even a short query-less path can share a huge backing
// (absolute-form URI with a long host, or a junk long method, both
// attacker-craftable), which would stay pinned for the whole flush window.
func capPath(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	return ownedText(p, requestEventPathMaxBytes)
}

// Limits of the text as sent: invalid bytes are repaired before the cut, since
// each grows to three in JSON. The app cuts longer text again.
const (
	requestEventPathMaxBytes = 1024
	requestEventUAMaxBytes   = 512
)

// capUA truncates a user-agent to <=512 bytes UTF-8-safe, as a copy.
func capUA(ua string) string { return ownedText(ua, requestEventUAMaxBytes) }

// ownedText returns s as valid UTF-8 of at most max bytes, in memory of its
// own size: the repair allocates its input's length, and a run of invalid
// bytes becomes one character. Cut first, so that a visitor's megabyte is
// neither read nor held.
func ownedText(s string, max int) string {
	if len(s) > 4*max {
		s = s[:4*max]
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return ownedTruncate(s, max)
}
