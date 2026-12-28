package apxstats

import (
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/require"
)

// The Coraza writer's pointer across a cluster's life, with no fold table. On a
// Caddy with Context.OnActive it is always the app of the config that serves. On
// one without, it is that of the last config that was read, and nobody's once that
// one was refused.
func TestCorazaWriterPublishLifecycle(t *testing.T) {
	ingest := newReloadIngest(t)
	t.Cleanup(func() { _ = caddy.Stop() })

	config := func(addr string, extra ...any) []byte {
		routes := append([]any{}, extra...)
		routes = append(routes, map[string]any{"handle": []any{map[string]any{"handler": "static_response", "status_code": 200, "body": "ok"}}})
		raw, err := json.Marshal(map[string]any{
			"admin": map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
			"apps": map[string]any{
				"apx_test_reload": map[string]any{},
				"apx_stats": map[string]any{"proxy_server_id": 89, "hash_salt": "salt",
					"ingest": map[string]any{"url": ingest.url, "auth_token": "t", "flush_interval_ms": 50}},
				"http": map[string]any{"grace_period": "1s", "servers": map[string]any{"edge": map[string]any{
					"listen": []string{addr}, "automatic_https": map[string]any{"disable": true},
					"routes": []any{map[string]any{"handle": []any{
						map[string]any{"handler": "apx_stats"},
						map[string]any{"handler": "subroute", "routes": routes},
					}}},
				}}},
			},
		})
		require.NoError(t, err)
		return raw
	}
	serves := func(addr string) {
		t.Helper()
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://" + addr + "/")
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, 200, resp.StatusCode)
	}

	// Cold start: published and started.
	addr := freeLoopbackAddr(t)
	require.NoError(t, caddy.Load(config(addr), true))
	first := corazaApp.Load()
	require.NotNil(t, first)
	require.True(t, first.started.Load())
	serves(addr)

	// Reload: the replacement takes over.
	second := freeLoopbackAddr(t)
	require.NoError(t, caddy.Load(config(second), true))
	live := corazaApp.Load()
	require.NotSame(t, first, live)
	require.True(t, live.started.Load())
	serves(second)

	// Refused at provision: only without the hook the live app has lost its place.
	bad := map[string]any{"handle": []any{map[string]any{"handler": "apx_no_such_handler"}}}
	require.Error(t, caddy.Load(config(freeLoopbackAddr(t), bad), true))
	if hasHook {
		require.Same(t, live, corazaApp.Load())
		detect(t, "refused while read", nil)
		arrives(t, "refused while read", func() bool { return ingest.detections("refused while read") == 1 })
	} else {
		require.Nil(t, corazaApp.Load())
	}
	serves(second)

	// Refused at Start, on an occupied listener. Caddy starts apps in random order, so
	// the replacement has either started or not. Go on until both were seen.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()
	for started, tries := map[bool]int{}, 0; len(started) < 2; tries++ {
		require.Less(t, tries, 200)
		require.Error(t, caddy.Load(config(occupied.Addr().String()), true))
		started[reloadStats.started.Load()]++
		if hasHook {
			require.Same(t, live, corazaApp.Load())
		} else {
			require.Nil(t, corazaApp.Load())
		}
	}
	if hasHook {
		detect(t, "refused at start", nil)
		arrives(t, "refused at start", func() bool { return ingest.detections("refused at start") == 1 })
	}
	serves(second)

	// Thrown away after all its apps have started.
	if hasHook {
		var late map[string]any
		require.NoError(t, json.Unmarshal(config(freeLoopbackAddr(t)), &late))
		late["admin"].(map[string]any)["config"].(map[string]any)["load"] = map[string]any{"module": "apx_no_such_loader"}
		raw, err := json.Marshal(late)
		require.NoError(t, err)
		for range 3 {
			require.ErrorContains(t, caddy.Load(raw, true), "apx_no_such_loader")
			require.Same(t, live, corazaApp.Load())
			overload.mu.Lock()
			owners := len(overload.owners)
			overload.mu.Unlock()
			require.Equal(t, 1, owners)
		}
		detect(t, "thrown away", nil)
		arrives(t, "thrown away", func() bool { return ingest.detections("thrown away") == 1 })
		serves(second)
	}

	// The next good load publishes again.
	third := freeLoopbackAddr(t)
	require.NoError(t, caddy.Load(config(third), true))
	final := corazaApp.Load()
	require.NotNil(t, final)
	require.True(t, final.started.Load())
	serves(third)
	detect(t, "after a good load", nil)
	arrives(t, "after a good load", func() bool { return ingest.detections("after a good load") == 1 })

	// Stop clears the pointer.
	require.NoError(t, caddy.Stop())
	require.Nil(t, corazaApp.Load())
}
