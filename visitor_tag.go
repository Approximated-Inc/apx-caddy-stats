package apxstats

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Abuse Monitor test-request tag (roadmap v2 V2-20).
//
// The control plane's victim-shaped test fetches carry one header,
// visitorTagHeader, whose value is
//
//	v1.<unix seconds>.<nonce>.<mac>
//
// where mac is base64url (no padding) of
// HMAC-SHA256(visitor_tag_key, "v1|<cluster>|<vhost>|<unix seconds>|<nonce>"),
// cluster is this app's proxy_server_id and vhost is the request's resolved
// vhost id. The key is per cluster (derived by the control plane from its
// internal key) and rides the apx_stats app config as visitor_tag_key.
//
// The handler deletes the header from every request before anything else
// in the chain runs, whatever its value and whether or not a key is
// configured, so no upstream ever receives it. After the chain returns, a
// tag that verifies (MAC, a 60 s window either side of now, and a nonce
// this process has not accepted before) marks the request a test request:
// its request_event row carries test_request, and it adds nothing to the
// counters, the unique-clients set or the domain-health track. Anything
// else is ignored, and the request is recorded as ordinary traffic.
const (
	visitorTagHeader  = "Edge-Visit-Tag"
	visitorTagVersion = "v1"
	visitorTagWindow  = 60 * time.Second
	// A nonce is kept twice the window, so it outlives every timestamp
	// that could still verify with it.
	visitorTagNonceTTL = 2 * visitorTagWindow
	visitorTagNonceMin = 16
	visitorTagNonceMax = 64
	// Bound on remembered nonces. When full (after sweeping expired ones),
	// a new nonce is refused: the request counts as ordinary traffic, never
	// as an unchecked test request.
	visitorTagNonceCap = 10000
	visitorTagMaxBytes = 256
)

// visitorTagNow is the clock, swapped by tests.
var visitorTagNow = time.Now

// stripVisitorTag removes every copy of the tag header from r and returns
// the single value it carried, or "" when it had none or more than one.
func stripVisitorTag(r *http.Request) string {
	values := r.Header.Values(visitorTagHeader)
	if len(values) == 0 {
		return ""
	}
	r.Header.Del(visitorTagHeader)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

// verifyVisitorTag reports whether raw is a valid, fresh, first-use tag for
// (cluster, vhost) under key. An empty key never verifies. The nonce is
// consumed only when the MAC and window both check out.
func verifyVisitorTag(raw string, key []byte, cluster, vhost uint32, nonces *visitorTagNonces) bool {
	if len(key) == 0 || raw == "" || len(raw) > visitorTagMaxBytes {
		return false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 4 || parts[0] != visitorTagVersion {
		return false
	}
	ts, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	nonce := parts[2]
	if !validVisitorTagNonce(nonce) {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	if !hmac.Equal(got, visitorTagMAC(key, cluster, vhost, ts, nonce)) {
		return false
	}
	now := visitorTagNow()
	age := now.Sub(time.Unix(ts, 0))
	if age > visitorTagWindow || age < -visitorTagWindow {
		return false
	}
	return nonces.claim(nonce, now)
}

func visitorTagMAC(key []byte, cluster, vhost uint32, ts int64, nonce string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(visitorTagVersion + "|" + strconv.FormatUint(uint64(cluster), 10) + "|" +
		strconv.FormatUint(uint64(vhost), 10) + "|" + strconv.FormatInt(ts, 10) + "|" + nonce))
	return m.Sum(nil)
}

// A nonce is base64url characters only, so it can never hold the "." or
// "|" separators.
func validVisitorTagNonce(n string) bool {
	if len(n) < visitorTagNonceMin || len(n) > visitorTagNonceMax {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// visitorTagNonces remembers accepted nonces until they can no longer
// verify. Per process: each machine refuses a nonce it has already accepted.
type visitorTagNonces struct {
	mu   sync.Mutex
	seen map[string]time.Time // nonce -> expiry
}

func newVisitorTagNonces() *visitorTagNonces {
	return &visitorTagNonces{seen: make(map[string]time.Time)}
}

// claim records nonce and reports true when it was not already held.
func (n *visitorTagNonces) claim(nonce string, now time.Time) bool {
	if n == nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if exp, ok := n.seen[nonce]; ok && now.Before(exp) {
		return false
	}
	if len(n.seen) >= visitorTagNonceCap {
		for k, exp := range n.seen {
			if !now.Before(exp) {
				delete(n.seen, k)
			}
		}
		if len(n.seen) >= visitorTagNonceCap {
			return false
		}
	}
	n.seen[strings.Clone(nonce)] = now.Add(visitorTagNonceTTL)
	return true
}

// Package level, so a config reload (a new StatsApp) cannot reopen a nonce
// accepted moments before it.
var processVisitorTagNonces = newVisitorTagNonces()

// visitorTagKeyer is implemented by StatsApp; test stubs may leave it out.
type visitorTagKeyer interface {
	VisitorTagKey() []byte
}

// isTestRequest verifies the tag stripped from r against the app's key for
// the request's resolved vhost.
func (h *StatsHandler) isTestRequest(raw string, vhostID uint32) bool {
	if raw == "" {
		return false
	}
	keyer, ok := h.app.(visitorTagKeyer)
	if !ok {
		return false
	}
	valid := verifyVisitorTag(raw, keyer.VisitorTagKey(), h.app.ProxyServerID(), vhostID, processVisitorTagNonces)
	if valid {
		metricRequestsTotal.WithLabelValues("test_request").Inc()
	}
	return valid
}
