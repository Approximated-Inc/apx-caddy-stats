package apxstats

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

// Every field of a request row that a visitor fills, or an origin on his
// request, with the oddest value the server lets through, sent as bytes and
// written by the real recorder and encoder. WIRE_OUT=file keeps the rows: the
// app has those of the images that cut text before repairing it
// (test/fixtures/analytics/odd_visitor_wire.ndjson) and refuses none.
func TestOddVisitorRequestsOnTheWire(t *testing.T) {
	a, f := lossApp(t)
	h := &StatsHandler{app: a}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "203.0.113.9:1234"
		repl := caddy.NewReplacer()
		repl.Set("http.reverse_proxy.upstream.address", "192.0.2.1:80")
		vars := map[string]any{"vhost_id": "3"}
		if r.Header.Get("X-Test-Challenged") != "" {
			vars = map[string]any{"apx_challenge_outcome": "issued"} // no vhost: the row holds the Host
		}
		ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
		status := 404
		if s, err := strconv.Atoi(r.Header.Get("X-Test-Status")); err == nil {
			status = s
		}
		_ = h.ServeHTTP(w, r.WithContext(context.WithValue(ctx, caddyhttp.VarsCtxKey, vars)), caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(status)
			return nil
		}))
	}))
	defer srv.Close()

	junk := func(n int) string { return strings.Repeat("\xff", n) }
	send := func(line, host string, headers ...string) {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		require.NoError(t, err)
		defer conn.Close()
		fmt.Fprintf(conn, "%s\r\nHost: %s\r\nConnection: close\r\n%s\r\n", line, host, strings.Join(append(headers, ""), "\r\n"))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		require.NotEqual(t, 400, resp.StatusCode, line)
	}

	const get, host, ua = "GET / HTTP/1.1", "h.example", "User-Agent: Mozilla/5.0"
	n := 0
	for _, r := range []struct {
		line, host string
		headers    []string
	}{
		{"GET /" + strings.Repeat("%FF", 1023) + " HTTP/1.1", host, []string{ua}},
		{"GET /" + strings.Repeat("a", 9000) + " HTTP/1.1", host, []string{ua}},
		{"GET /" + strings.Repeat("%F0%9F%98%80", 400) + " HTTP/1.1", host, []string{ua}},
		{"GET /%00%0A%22%5C%E2%80%A8%7F%ED%A0%80<> HTTP/1.1", host, []string{ua}},
		{"GET http://" + strings.Repeat("b", 300) + "/x HTTP/1.1", host, []string{ua}},
		{strings.Repeat("M", 2000) + " / HTTP/1.0", host, []string{ua}},
		{get, host, []string{"User-Agent: " + junk(512)}},
		{get, host, []string{"User-Agent: curl/8 " + junk(200)}},
		{get, host, []string{"User-Agent: " + strings.Repeat("u", 9000)}},
		{get, host, []string{"User-Agent: a" + strings.Repeat("\u00e9", 400)}},
		{get, host, []string{"User-Agent: \"\\\t" + junk(1)}},
		{get, host, nil},
		{get, host, []string{ua, "CF-Connecting-IP: " + junk(100), "X-Forwarded-For: not, an address"}},
		{get, host, []string{ua, "CF-Connecting-IP: fe80::1%eth0", "CF-Ray: x"}},
		{get, host, []string{ua, "X-Forwarded-For: 1.2.3.4, ::ffff:5.6.7.8"}},
		{get, host, []string{ua, "Referer: " + junk(9000), "Cookie: " + junk(9000), "Accept-Language: " + junk(900)}},
		{get, strings.Repeat("H", 900) + ":99999", []string{ua, "X-Test-Challenged: 1"}},
		{get, "%ff%fe:x", []string{ua, "X-Test-Challenged: 1"}},
		{get, host, []string{ua, "X-Test-Status: 600"}},
		{get, host, []string{ua, "X-Test-Status: 999"}},
	} {
		send(r.line, r.host, r.headers...)
		n++
	}

	a.flushBatch(0, false)
	var wire bytes.Buffer
	events := 0
	for _, raw := range f.raws() {
		for _, line := range bytes.Split(raw, newlineBytes) {
			if len(line) == 0 {
				continue
			}
			var row struct {
				Type string `json:"_type"`
				Path string `json:"path"`
				UA   string `json:"ua"`
			}
			require.NoError(t, json.Unmarshal(line, &row))
			switch row.Type {
			case "request_event":
				events++
				require.LessOrEqual(t, len(row.Path), requestEventPathMaxBytes)
				require.LessOrEqual(t, len(row.UA), requestEventUAMaxBytes)
			case "counter", "challenge_attempt":
			case "request_loss":
				t.Fatalf("a report: %s", line)
			default:
				continue
			}
			wire.Write(line)
			wire.WriteByte('\n')
		}
	}
	require.Equal(t, n, events)
	if out := os.Getenv("WIRE_OUT"); out != "" {
		require.NoError(t, os.WriteFile(out, wire.Bytes(), 0o644))
	}
}
