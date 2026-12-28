package apxstats

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// A buffered row holds about what it is counted for, whatever large text the
// request carried: measured on the heap, over real connections.
func TestRowsHoldNoLargerTextThanTheyCount(t *testing.T) {
	const n, large = 40, 900 << 10
	get := func(target, header string) string {
		return "GET " + target + " HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n" + header + "\r\n"
	}
	invalid := strings.Repeat("\xff", large)
	for name, c := range map[string]struct {
		request, path, ua, host string
		challenge               bool
	}{
		"user agent, invalid":         {request: get("/a", "User-Agent: "+invalid+"\r\n"), path: "/a", ua: "\uFFFD"},
		"user agent, valid":           {request: get("/a", "User-Agent: "+strings.Repeat("u", large)+"\r\n"), path: "/a", ua: strings.Repeat("u", 512)},
		"path, invalid":               {request: get("/"+strings.Repeat("%FF", large/3), ""), path: "/\uFFFD"},
		"path, raw invalid":           {request: get("/"+invalid, ""), path: "/\uFFFD"},
		"path in front of a query":    {request: get("/a?"+strings.Repeat("q", large), ""), path: "/a"},
		"host of a long absolute URI": {request: get("http://shop.example/a?"+strings.Repeat("q", large), ""), path: "/a", host: "shop.example", challenge: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := lossApp(t)
			a.memGov = newMemGovernor(256<<20, stubRSS(0), nil)
			a.requestEvents.gov = a.memGov
			h := &StatsHandler{app: a}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				vars := map[string]any{"vhost_id": "3"}
				if c.challenge {
					vars = map[string]any{"apx_challenge_outcome": "issued"}
				}
				ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
				_ = h.ServeHTTP(w, r.WithContext(context.WithValue(ctx, caddyhttp.VarsCtxKey, vars)),
					caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
			}))
			defer srv.Close()
			send := func() {
				conn, err := net.Dial("tcp", srv.Listener.Addr().String())
				require.NoError(t, err)
				defer conn.Close()
				_, err = io.WriteString(conn, c.request)
				require.NoError(t, err)
				answer, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Contains(t, string(answer[:min(len(answer), 20)]), "200 OK")
			}
			send()
			before := liveHeap()
			for i := 0; i < n; i++ {
				send()
			}
			held := liveHeap() - before
			a.requestEvents.mu.Lock()
			rows, counted := a.requestEvents.rows, a.requestEvents.reservedBytes
			a.requestEvents.mu.Unlock()
			require.Len(t, rows, n+1)
			require.Equal(t, []string{c.path, c.ua, c.host}, []string{rows[n].Path, rows[n].UA, rows[n].Host})
			require.Less(t, held, int64(counted)+2<<20, "%d rows counted at %d bytes", n+1, counted)
			runtime.KeepAlive(a)
		})
	}
}
