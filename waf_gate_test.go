package apxstats

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeGate struct {
	mu          sync.Mutex
	why, closed map[string]uint64
	missed      map[int]uint64
}

func (f *fakeGate) CleanGateCounts() (int64, map[string]uint64, map[int]uint64, map[string]uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	why := make(map[string]uint64, len(f.why))
	for k, v := range f.why {
		why[k] = v
	}
	missed := make(map[int]uint64, len(f.missed))
	for k, v := range f.missed {
		missed[k] = v
	}
	closed := make(map[string]uint64, len(f.closed))
	for k, v := range f.closed {
		closed[k] = v
	}
	return 1_800_000_000, why, missed, closed
}

func TestWafGateRow(t *testing.T) {
	f := &fakeGate{why: map[string]uint64{}}
	g := &wafGateReporter{counter: f}
	const baseSec uint32 = 1_800_000_000
	if g.take(baseSec, false) != nil {
		t.Error("a row without anything counted")
	}
	if g.take(baseSec, true) != nil {
		t.Error("a forced row without anything counted")
	}
	f.why["clean"], f.why["reason_a"], f.missed, f.closed = 5, 2, map[int]uint64{942190: 1}, map[string]uint64{"files": 1}
	// First flush 30 seconds after startup (still inside startup minute): ts must be >= since.
	r := g.take(baseSec+30, false)
	if r == nil {
		t.Fatal("no row")
	}
	if int64(r.tsSec) < r.since {
		t.Fatalf("ts %d < since %d", r.tsSec, r.since)
	}
	f.why = map[string]uint64{"clean": 9}
	if g.take(baseSec+30, false) != nil || g.take(baseSec+30+(wafGateMinutes-1)*60, false) != nil {
		t.Error("a second row too soon")
	}
	r2 := g.take(baseSec+30+wafGateMinutes*60, false)
	if r2 == nil {
		t.Fatal("no second row")
	}
	if r2.tsSec <= r.tsSec {
		t.Errorf("expected strictly increasing ts: %d <= %d", r2.tsSec, r.tsSec)
	}
	if g.take(baseSec+30+3*wafGateMinutes*60, false) != nil {
		t.Error("a row with nothing new")
	}
	// Forced take ships immediately when counts advanced, even within the same second,
	// with a strictly higher ts so downstream retains the final snapshot.
	f.why["clean"] = 12
	if g.take(r2.tsSec, false) != nil {
		t.Error("unforced row should respect interval")
	}
	r3 := g.take(r2.tsSec, true)
	if r3 == nil {
		t.Fatal("forced row should ship new counts immediately")
	}
	if r3.tsSec <= r2.tsSec {
		t.Errorf("forced row ts %d must beat prior ts %d", r3.tsSec, r2.tsSec)
	}
	// Before ingest acknowledges r3, another forced exit flush still ships it;
	// once acknowledged, a duplicate forced flush is suppressed.
	if g.take(r2.tsSec, true) == nil {
		t.Error("forced row should still ship while prior snapshot is unacknowledged")
	}
	g.onAck(r3.total)
	if g.take(r2.tsSec, true) != nil {
		t.Error("forced row should not repeat already-acknowledged counts")
	}
	// Failed delivery of a new unacknowledged snapshot rolls sent back to acked.
	f.why["clean"] = 18
	r4 := g.take(r3.tsSec+wafGateMinutes*60, false)
	if r4 == nil {
		t.Fatal("expected row for updated counts")
	}
	g.onDrop(r4.total)
	if rRetry := g.take(r4.tsSec+1, false); rRetry == nil || rRetry.total != r4.total {
		t.Fatalf("expected retry row after drop, got %+v", rRetry)
	}
	g.onAck(r4.total)
	// Dropping an older total after a newer row succeeded must not clear sent state.
	g.onDrop(r2.total)
	if g.take(r4.tsSec+2, true) != nil {
		t.Error("stale onDrop should not force resend of already-acknowledged counts")
	}

	body, err := encodeBatchWith(batchParts{machineID: "m1", wafGate: r}, 7, baseSec/60, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	line, _ := io.ReadAll(z)
	var got map[string]any
	if err := json.Unmarshal(line, &got); err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	tsParsed, err := time.Parse(time.RFC3339, got["ts"].(string))
	require.NoError(t, err)
	sinceParsed, err := time.Parse(time.RFC3339, got["since"].(string))
	require.NoError(t, err)
	require.False(t, tsParsed.Before(sinceParsed), "encoded ts %v must be >= since %v", tsParsed, sinceParsed)
	want := map[string]any{
		"_type": "waf_gate", "ts": got["ts"], "since": got["since"], "proxy_server_id": 7.0, "machine_id": "m1",
		"why": map[string]any{"clean": 5.0, "reason_a": 2.0}, "missed": map[string]any{"942190": 1.0}, "closed": map[string]any{"files": 1.0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s", line)
	}
	t.Logf("%s", line)
}

// Without the connector's module nothing ships.
func TestWafGateAbsent(t *testing.T) {
	if new(wafGateReporter).take(100, false) != nil {
		t.Error("a row without a WAF")
	}
	if new(wafGateReporter).take(100, true) != nil {
		t.Error("a forced row without a WAF")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestWafGateStopFlushOnlyOnProcessExit verifies that flushLoop's final drain
// forces a waf_gate row when Caddy is exiting the process, and does NOT force
// one during a config reload within the 5-minute interval.
func TestWafGateStopFlushOnlyOnProcessExit(t *testing.T) {
	runCase := func(t *testing.T, exiting bool) []map[string]any {
		t.Helper()
		var mu sync.Mutex
		var gateRows []map[string]any
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gz, err := gzip.NewReader(r.Body)
			require.NoError(t, err)
			defer gz.Close()
			raw, err := io.ReadAll(gz)
			require.NoError(t, err)
			for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
				if len(line) == 0 {
					continue
				}
				var row map[string]any
				require.NoError(t, json.Unmarshal(line, &row))
				if row["_type"] == "waf_gate" {
					mu.Lock()
					gateRows = append(gateRows, row)
					mu.Unlock()
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		})

		f := &fakeGate{why: map[string]uint64{"clean": 10}}
		nowMin := uint32(time.Now().Unix() / 60)

		prevGate := wafGate
		wafGate = &wafGateReporter{counter: f, minute: nowMin, sent: 10, acked: 10}
		wafGate.once.Do(func() {})
		defer func() { wafGate = prevGate }()

		prevExiting := processExiting
		processExiting = func() bool { return exiting }
		defer func() { processExiting = prevExiting }()

		app := newTestApp(t, "http://ingest.local/stats", "test-token")
		app.client = &http.Client{Transport: transport, Timeout: 2 * time.Second}
		app.cfg.flushInterval = time.Hour
		app.cfg.stopWait = 2 * time.Second
		app.cfg.shutdownDeadline = 2 * time.Second
		app.cfg.shutdownMaxRetries = 1
		require.NoError(t, app.Start())

		// Advance counts after the last regular flush, still within wafGateMinutes.
		f.mu.Lock()
		f.why["clean"] = 25
		f.mu.Unlock()

		require.NoError(t, app.Stop())
		finishShipper(t, app)

		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), gateRows...)
	}

	t.Run("reload does not force waf_gate row within interval", func(t *testing.T) {
		rows := runCase(t, false)
		require.Empty(t, rows, "reload within 5-minute interval must not force a waf_gate row")
	})

	t.Run("process exit forces final waf_gate row", func(t *testing.T) {
		rows := runCase(t, true)
		require.Len(t, rows, 1, "process exit must force a final waf_gate row")
		why, _ := rows[0]["why"].(map[string]any)
		require.Equal(t, float64(25), why["clean"])
	})

	t.Run("process exit skips duplicate waf_gate row when unchanged", func(t *testing.T) {
		var mu sync.Mutex
		var gateRows []map[string]any
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gz, err := gzip.NewReader(r.Body)
			require.NoError(t, err)
			defer gz.Close()
			raw, err := io.ReadAll(gz)
			require.NoError(t, err)
			for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
				if len(line) == 0 {
					continue
				}
				var row map[string]any
				require.NoError(t, json.Unmarshal(line, &row))
				if row["_type"] == "waf_gate" {
					mu.Lock()
					gateRows = append(gateRows, row)
					mu.Unlock()
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		})
		f := &fakeGate{why: map[string]uint64{"clean": 10}}
		nowMin := uint32(time.Now().Unix() / 60)
		prevGate := wafGate
		wafGate = &wafGateReporter{counter: f, minute: nowMin, sent: 10, acked: 10}
		wafGate.once.Do(func() {})
		defer func() { wafGate = prevGate }()
		prevExiting := processExiting
		processExiting = func() bool { return true }
		defer func() { processExiting = prevExiting }()

		app := newTestApp(t, "http://ingest.local/stats", "test-token")
		app.client = &http.Client{Transport: transport, Timeout: 2 * time.Second}
		app.cfg.flushInterval = time.Hour
		app.cfg.stopWait = 2 * time.Second
		app.cfg.shutdownDeadline = 2 * time.Second
		require.NoError(t, app.Start())
		require.NoError(t, app.Stop())
		finishShipper(t, app)
		require.Empty(t, gateRows)
	})
}

func TestWafGateSplitBatchAndUndecided(t *testing.T) {
	f := &fakeGate{why: map[string]uint64{"clean": 7}, missed: map[int]uint64{942100: 1}}
	r := (&wafGateReporter{counter: f}).take(1_800_000_060, true)
	require.NotNil(t, r)

	// Force a split encode by giving a tiny raw cut limit.
	snap := map[Key]*Counter{
		{VhostID: 1, Status: 200}: {RequestCount: 3},
		{VhostID: 2, Status: 200}: {RequestCount: 4},
	}
	parts, err := encodeBatchSplit(batchParts{
		machineID: "m1",
		wafGate:   r,
		limits:    batchLimits{raw: 200, gz: 1 << 20},
	}, 7, 1_800_000_060/60, snap, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Greater(t, len(parts), 1, "expected split into multiple parts")

	foundGate := false
	for _, p := range parts {
		gz, err := gzip.NewReader(bytes.NewReader(p.body))
		require.NoError(t, err)
		raw, err := io.ReadAll(gz)
		require.NoError(t, err)
		_ = gz.Close()
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var row map[string]any
			require.NoError(t, json.Unmarshal(line, &row))
			if row["_type"] == "waf_gate" {
				foundGate = true
				require.Equal(t, r.total, p.wafGateTotal, "split part carrying waf_gate must track total for drop rollback")
			}
		}
	}
	require.True(t, foundGate, "waf_gate row must appear in split batch")

	// Undecided app must not consume shared waf_gate counts.
	prevGate := wafGate
	wafGate = &wafGateReporter{counter: f}
	wafGate.once.Do(func() {})
	defer func() { wafGate = prevGate }()
	app := newTestApp(t, "http://ingest.local/stats", "test-token")
	app.undecided.Store(true)
	_, _, _, ok := app.drainAndEncodePartsWith(false, true)
	require.False(t, ok, "undecided app must not take waf_gate row")
	require.Equal(t, uint64(0), wafGate.sent, "undecided app must leave wafGate.sent untouched")
}

func TestWafGateRetryAfterDeliveryFailure(t *testing.T) {
	f := &fakeGate{why: map[string]uint64{"clean": 15}}
	prevGate := wafGate
	wafGate = &wafGateReporter{counter: f}
	wafGate.once.Do(func() {})
	defer func() { wafGate = prevGate }()

	parts, _, _, ok := newTestApp(t, "http://ingest.local/stats", "test-token").drainAndEncodePartsWith(false, true)
	require.True(t, ok)
	require.Equal(t, uint64(15), wafGate.sent)

	// Simulate delivery drop via batchPart.fail(): sent state resets so next take retries.
	for i := range parts {
		parts[i].fail()
	}
	require.Equal(t, uint64(0), wafGate.sent)

	parts2, _, _, ok2 := newTestApp(t, "http://ingest.local/stats", "test-token").drainAndEncodePartsWith(false, false)
	require.True(t, ok2)
	require.NotEmpty(t, parts2)
	require.Equal(t, uint64(15), wafGate.sent)
}
