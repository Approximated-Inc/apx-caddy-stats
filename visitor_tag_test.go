package apxstats

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

const testVisitorTagKey = "test-key"

// The control plane signs with the same construction; this vector is
// pinned on both sides (Approximated.AbuseMonitor.EdgeVisitorTag's test).
func TestVisitorTagMACVector(t *testing.T) {
	got := base64.RawURLEncoding.EncodeToString(visitorTagMAC([]byte(testVisitorTagKey), 42, 100, 1700000000, "AAAAAAAAAAAAAAAAAAAAAA"))
	require.Equal(t, "AWoOREiC9rZuD5MNDw4rFN75fQ7xe3UIdQt5yMe37uc", got)
}

func freshNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

func signVisitorTag(key string, cluster, vhost uint32, ts int64, nonce string) string {
	mac := visitorTagMAC([]byte(key), cluster, vhost, ts, nonce)
	return fmt.Sprintf("v1.%d.%s.%s", ts, nonce, base64.RawURLEncoding.EncodeToString(mac))
}

type visitorTagResult struct {
	upstreamSaw []string
	counters    int
	uniques     uint64
	rows        []requestEventRow
	wire        []map[string]any
}

// serveTagged runs one request for vhost 100 through the handler with the
// given tag header values, recording what the upstream saw.
func serveTagged(t *testing.T, key string, modeV2 bool, tags ...string) visitorTagResult {
	t.Helper()
	a := newTestApp(t, "http://unused", "secret", func(a *StatsApp) {
		a.VisitorTagKeyValue = key
		a.hashSalt = "salt"
		a.Ingest.RequestEvents = &RequestEventsConfig{Enabled: true, ModeV2: modeV2, MaxRows: 20}
	})
	h := &StatsHandler{app: a}
	r := newRequestWithReplacer("GET", "/page", "100", upstreamSelected("upstream:80"))
	for _, tag := range tags {
		r.Header.Add(visitorTagHeader, tag)
	}
	var res visitorTagResult
	require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		res.upstreamSaw = r.Header.Values(visitorTagHeader)
		return nextHandler(200).ServeHTTP(w, r)
	})))
	res.counters = a.counterCount()
	res.uniques = a.uniqueHashTotal()
	rows, overflow := drained(a.requestEvents)
	require.Zero(t, overflow)
	res.rows = rows
	body, err := encodeBatch(42, 0, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, pieces(rows))
	require.NoError(t, err)
	for _, line := range strings.Split(strings.TrimSpace(gunzipString(t, body)), "\n") {
		if line == "" {
			continue
		}
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &got))
		res.wire = append(res.wire, got)
	}
	return res
}

func requireTestRequest(t *testing.T, res visitorTagResult) {
	t.Helper()
	require.Empty(t, res.upstreamSaw, "the upstream must never receive the tag")
	require.Zero(t, res.counters, "a test request adds no counter")
	require.Zero(t, res.uniques, "a test request adds no unique client")
	require.Len(t, res.rows, 1)
	require.True(t, res.rows[0].TestRequest)
	require.Len(t, res.wire, 1)
	require.Equal(t, true, res.wire[0]["test_request"])
}

func requireOrdinary(t *testing.T, res visitorTagResult) {
	t.Helper()
	require.Empty(t, res.upstreamSaw, "the upstream must never receive the tag")
	require.Equal(t, 1, res.counters)
	require.Equal(t, uint64(1), res.uniques)
	require.Len(t, res.rows, 1)
	require.False(t, res.rows[0].TestRequest)
	require.Len(t, res.wire, 1)
	require.NotContains(t, res.wire[0], "test_request")
}

func TestVisitorTagValid(t *testing.T) {
	for _, modeV2 := range []bool{false, true} {
		t.Run(strconv.FormatBool(modeV2), func(t *testing.T) {
			tag := signVisitorTag(testVisitorTagKey, 42, 100, time.Now().Unix(), freshNonce(t))
			requireTestRequest(t, serveTagged(t, testVisitorTagKey, modeV2, tag))
		})
	}
}

func TestVisitorTagRejected(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name string
		key  string
		tags func(t *testing.T) []string
	}{
		{"missing", testVisitorTagKey, func(t *testing.T) []string { return nil }},
		{"expired", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag(testVisitorTagKey, 42, 100, now-61, freshNonce(t))}
		}},
		{"future", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag(testVisitorTagKey, 42, 100, now+61, freshNonce(t))}
		}},
		{"wrong_key", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag("another-key", 42, 100, now, freshNonce(t))}
		}},
		{"wrong_cluster", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag(testVisitorTagKey, 43, 100, now, freshNonce(t))}
		}},
		{"wrong_vhost", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag(testVisitorTagKey, 42, 101, now, freshNonce(t))}
		}},
		{"no_key_configured", "", func(t *testing.T) []string {
			return []string{signVisitorTag("", 42, 100, now, freshNonce(t))}
		}},
		{"two_values", testVisitorTagKey, func(t *testing.T) []string {
			tag := signVisitorTag(testVisitorTagKey, 42, 100, now, freshNonce(t))
			return []string{tag, tag}
		}},
		{"garbage", testVisitorTagKey, func(t *testing.T) []string { return []string{"true"} }},
		{"short_nonce", testVisitorTagKey, func(t *testing.T) []string {
			return []string{signVisitorTag(testVisitorTagKey, 42, 100, now, "abc")}
		}},
		{"bad_version", testVisitorTagKey, func(t *testing.T) []string {
			return []string{"v2" + strings.TrimPrefix(signVisitorTag(testVisitorTagKey, 42, 100, now, freshNonce(t)), "v1")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, modeV2 := range []bool{false, true} {
				requireOrdinary(t, serveTagged(t, tc.key, modeV2, tc.tags(t)...))
			}
		})
	}
}

func TestVisitorTagReplayedNonce(t *testing.T) {
	tag := signVisitorTag(testVisitorTagKey, 42, 100, time.Now().Unix(), freshNonce(t))
	requireTestRequest(t, serveTagged(t, testVisitorTagKey, true, tag))
	requireOrdinary(t, serveTagged(t, testVisitorTagKey, true, tag))
}

// A tag that fails verification must not use up its nonce: a forged tag
// cannot burn the nonce of a genuine one.
func TestVisitorTagFailedTagKeepsNonce(t *testing.T) {
	nonce := freshNonce(t)
	now := time.Now().Unix()
	requireOrdinary(t, serveTagged(t, testVisitorTagKey, true, signVisitorTag("another-key", 42, 100, now, nonce)))
	requireTestRequest(t, serveTagged(t, testVisitorTagKey, true, signVisitorTag(testVisitorTagKey, 42, 100, now, nonce)))
}

// The monitor shortcut and the holder-only instance return before any
// recording, and must still strip the tag.
func TestVisitorTagStrippedOnEveryPath(t *testing.T) {
	tag := signVisitorTag(testVisitorTagKey, 42, 100, time.Now().Unix(), freshNonce(t))
	for _, tc := range []struct {
		name    string
		holder  bool
		monitor bool
	}{
		{"monitor", false, true},
		{"holder_only", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t, "http://unused", "secret", func(a *StatsApp) { a.VisitorTagKeyValue = testVisitorTagKey })
			h := &StatsHandler{app: a, HolderOnly: tc.holder}
			r := newRequestWithReplacer("GET", "/", "100", nil)
			r.Header.Set(visitorTagHeader, tag)
			if tc.monitor {
				r.Header.Set("apx-monitor", "true")
			}
			var saw []string
			require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				saw = r.Header.Values(visitorTagHeader)
				return nextHandler(200).ServeHTTP(w, r)
			})))
			require.Empty(t, saw)
		})
	}
}

func TestVisitorTagNonceStoreBounded(t *testing.T) {
	n := newVisitorTagNonces()
	now := time.Now()
	for i := 0; i < visitorTagNonceCap; i++ {
		require.True(t, n.claim(fmt.Sprintf("nonce-%016d", i), now))
	}
	require.False(t, n.claim("one-more-nonce-xx", now), "a full store refuses new nonces")
	later := now.Add(visitorTagNonceTTL)
	require.True(t, n.claim("one-more-nonce-xx", later), "expired nonces are swept when full")
	require.LessOrEqual(t, len(n.seen), visitorTagNonceCap)
}

func TestVisitorTagNonceOutlivesWindow(t *testing.T) {
	n := newVisitorTagNonces()
	now := time.Now()
	require.True(t, n.claim("nonce-aaaaaaaaaaaa", now))
	require.False(t, n.claim("nonce-aaaaaaaaaaaa", now.Add(2*visitorTagWindow-time.Second)))
}
