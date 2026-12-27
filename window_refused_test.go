package apxstats

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func requireMarked(t *testing.T, rows []requestEventRow, want, wantOK uint32) {
	t.Helper()
	require.NotEmpty(t, rows)
	for i, r := range rows {
		if want == 0 {
			require.Nil(t, r.Window, "row %d", i)
			continue
		}
		require.NotNil(t, r.Window, "row %d", i)
		require.Equal(t, [3]uint32{want, wantOK, uint32(len(rows))}, [3]uint32{r.Window.Refused, r.Window.RefusedOK, r.Window.Kept}, "row %d", i)
		require.Equal(t, *rows[0].Window, *r.Window)
	}
}

// Whatever refuses a row marks every row of its window, before and after
// the refusal, and only that window.
func TestEveryRefusalReasonMarksItsWindow(t *testing.T) {
	rss := uint64(0)
	reasons := map[string]func() (r *requestEventRecorder, refuse, relieve func()){
		"row cap": func() (*requestEventRecorder, func(), func()) {
			return newRequestEventRecorderV2(20, 1000, nil), func() {}, func() {}
		},
		"memory share": func() (*requestEventRecorder, func(), func()) {
			g := newMemGovernor(1<<30, stubRSS(0), nil)
			held := int(g.shareBudget)
			return newRequestEventRecorderV2(1000, 1000, g),
				func() { g.bufferBytes.Add(int64(held)) }, func() { g.bufferBytes.Add(-int64(held)) }
		},
		"memory ceiling": func() (*requestEventRecorder, func(), func()) {
			rss = 0
			g := newMemGovernor(1<<30, func() (uint64, bool) { return rss, true }, nil)
			return newRequestEventRecorderV2(1000, 1000, g),
				func() { rss = g.rssCeiling + 1; g.refreshRSS() }, func() { rss = 0; g.refreshRSS() }
		},
	}
	for name, build := range reasons {
		t.Run(name, func(t *testing.T) {
			r, refuse, relieve := build()
			record := func(n int) {
				for range n {
					r.record(requestEventRow{V2: true, Disposition: dispServed, Status: 404})
				}
			}
			record(20)
			refuse()
			// Near a memory limit only every 16th is tried, and those between
			// count from the first refusal on.
			for range pressureSampleMaxFactor {
				if record(1); r.overflow > 0 {
					break
				}
			}
			record(6 * pressureSampleMaxFactor)
			r.record(requestEventRow{V2: true, Disposition: dispServed, Status: 200})
			rows, overflow := r.drain()
			require.GreaterOrEqual(t, overflow, uint64(7))
			require.Len(t, rows, 20)
			requireMarked(t, rows, 6*pressureSampleMaxFactor+2, 1)

			relieve()
			record(5)
			rows, overflow = r.drain()
			require.Zero(t, overflow)
			require.Len(t, rows, 5)
			requireMarked(t, rows, 0, 0)
		})
	}
}

// One refused row is enough, and only a 4xx is left out of the second count.
func TestOneRefusalMarks(t *testing.T) {
	refuse := func(row requestEventRow, ok uint32) {
		r := newRequestEventRecorderV2(3, 1000, nil)
		for range 4 {
			r.record(row)
		}
		rows, _ := r.drain()
		require.Len(t, rows, 3)
		requireMarked(t, rows, 1, ok)
	}
	for status, ok := range map[uint16]uint32{200: 1, 301: 1, 399: 1, 400: 0, 499: 0, 500: 1, 0: 1} {
		refuse(requestEventRow{V2: true, Disposition: dispServed, Status: status}, ok)
	}
	// Nor is a row the app's error share leaves out: no challenge page or
	// block is a success of the origin.
	for disp, ok := range map[string]uint32{dispServed: 1, dispChallengePassedPrior: 1, dispChallengeIssued: 0, dispChallengePassed: 0, dispChallengeFailed: 0, dispWafBlocked: 0, dispRateLimited: 0} {
		refuse(requestEventRow{V2: true, Disposition: disp, Status: 200}, ok)
	}
	refuse(requestEventRow{V2: true, Disposition: dispServed, Status: 200, DefenseExempt: true}, 0)
	refuse(requestEventRow{V2: true, Disposition: dispServed, Status: 200, FrontProxy: "cloudflare"}, 0)
}

// A machine over its memory ceiling from a window's start to its end still
// keeps one row, or nothing would say what it refused.
func TestRefusedWindowKeepsItsFirstRow(t *testing.T) {
	rss := uint64(0)
	g := newMemGovernor(1<<30, func() (uint64, bool) { return rss, true }, nil)
	rss = g.rssCeiling + 1
	g.refreshRSS()
	r := newRequestEventRecorderV2(1000, 1000, g)
	for range 3 {
		for range 40 {
			r.record(requestEventRow{V2: true, Disposition: dispServed, Status: 200})
		}
		rows, overflow := r.drain()
		require.Len(t, rows, 1)
		require.Positive(t, overflow)
		// Those between it and the first refusal are in its own weight.
		requireMarked(t, rows, 40-uint32(rows[0].SampleRate), 40-uint32(rows[0].SampleRate))
		require.Zero(t, g.bufferBytes.Load())
	}
	r.drain()
	require.Zero(t, g.bufferBytes.Load())
}

// A window runs from one drain to the next, and shares its id with no other,
// not even one of another recorder at the same time.
func TestWindowsHaveTheirOwnIDAndBounds(t *testing.T) {
	now := int64(1000)
	clock := func() int64 { return now }
	ids := map[uint64]bool{}
	recorders := []*requestEventRecorder{newRequestEventRecorderV2(1, 1000, nil), newRequestEventRecorderV2(1, 1000, nil)}
	for _, r := range recorders {
		r.nowMs, r.startMs = clock, now
	}
	flush := func(n int, start, end int64) {
		t.Helper()
		for _, r := range recorders {
			for range n {
				r.record(requestEventRow{V2: true, Disposition: dispServed})
			}
			rows, _ := r.drain()
			if n > 1 {
				require.Equal(t, [2]int64{start, end}, [2]int64{rows[0].Window.StartMs, rows[0].Window.EndMs})
				require.False(t, ids[rows[0].Window.ID])
				ids[rows[0].Window.ID] = true
			}
		}
	}
	now = 31_000
	flush(3, 1000, 31_000)
	now = 40_000
	flush(3, 31_000, 40_000)
	now = 70_000
	flush(1, 0, 0) // nothing refused, and the next one starts here
	now = 100_000
	flush(3, 70_000, 100_000)
	now = 90_000 // the clock stepped back
	flush(3, 100_000, 100_000)
	require.Len(t, ids, 8)

	before := time.Now().UnixMilli()
	r := newRequestEventRecorder(1, 0, nil)
	r.record(requestEventRow{})
	r.record(requestEventRow{})
	rows, _ := r.drain()
	require.GreaterOrEqual(t, rows[0].Window.StartMs, before)
	require.LessOrEqual(t, rows[0].Window.EndMs, time.Now().UnixMilli())
}

// Counts past the field's range stay at its largest value.
func TestWindowRefusedClamps(t *testing.T) {
	r := newRequestEventRecorderV2(1, 1000, nil)
	r.record(requestEventRow{V2: true, Disposition: dispServed})
	r.overflow, r.lost, r.lostOK = 1<<32, 1<<32+5, 1<<32+3
	rows, _ := r.drain()
	requireMarked(t, rows, 1<<32-1, 1<<32-1)
}

// Rows and counts come from one window, also while requests are recorded:
// every request is a row or in the count of the rows it was refused behind.
func TestConcurrentDrainsMarkTheirOwnWindow(t *testing.T) {
	const writers, each, maxRows = 8, 20_000, 50
	r := newRequestEventRecorderV2(maxRows, 1000, nil)
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				r.record(requestEventRow{V2: true, Disposition: dispServed, Status: 200})
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	total := 0
	for last := false; !last; {
		select {
		case <-done:
			last = true
		default:
		}
		rows, overflow := r.drain()
		if overflow > 0 {
			require.Len(t, rows, maxRows)
		}
		if len(rows) > 0 {
			requireMarked(t, rows, uint32(overflow), uint32(overflow))
		}
		total += len(rows) + int(overflow)
	}
	require.Equal(t, writers*each, total)
}

// Sampling refuses nothing: a sampled row carries its weight.
func TestSamplingAloneDoesNotMark(t *testing.T) {
	r := newRequestEventRecorderV2(1000, 10, nil)
	for range 500 {
		r.record(requestEventRow{V2: true, Disposition: dispWafBlocked})
	}
	rows, overflow := r.drain()
	require.Zero(t, overflow)
	require.Greater(t, rows[len(rows)-1].SampleRate, uint16(1))
	requireMarked(t, rows, 0, 0)

	g := newMemGovernor(1<<30, stubRSS(0), nil)
	require.True(t, g.tryReserve(int(float64(g.shareBudget)*0.9)))
	r = newRequestEventRecorderV2(100_000, 1000, g)
	for range 500 {
		r.record(requestEventRow{V2: true, Disposition: dispServed})
	}
	rows, overflow = r.drain()
	require.Zero(t, overflow)
	require.Greater(t, rows[0].SampleRate, uint16(1))
	requireMarked(t, rows, 0, 0)
}

func encodeOne(t *testing.T, row requestEventRow) string {
	t.Helper()
	var b bytes.Buffer
	require.NoError(t, encodeRequestEventRow(&b, 42, row))
	return b.String()
}

// The mark is the last fields of the row, absent when nothing was refused.
func TestWindowRefusedWireAndSize(t *testing.T) {
	row := floodRow(1, 2, rand.New(rand.NewSource(1)), "ua")
	plain := encodeOne(t, row)
	require.NotContains(t, plain, "window_refused")
	row.Window = &refusedWindow{ID: 18446744073709551615, StartMs: 1767225600000, EndMs: 1767225630000, Kept: 5, Refused: 4294967295, RefusedOK: 7}
	const mark = `,"window_id":18446744073709551615,"window_start_ms":1767225600000,"window_end_ms":1767225630000,"window_kept":5,"window_refused":4294967295,"window_refused_ok":`
	marked := encodeOne(t, row)
	require.Equal(t, plain[:len(plain)-len("}\n")]+mark+"7}\n", marked)
	require.True(t, json.Valid([]byte(marked)))
	// Whatever else the row says. A zero second count is sent: absent would
	// read as unknown.
	row.DefenseExempt, row.TestRequest, row.Window.RefusedOK = true, true, 0
	require.True(t, strings.HasSuffix(encodeOne(t, row), mark+"0}\n"))
	row.V2 = false
	require.True(t, strings.HasSuffix(encodeOne(t, row), mark+"0}\n"))
	require.EqualValues(t, 304, unsafe.Sizeof(row), "one word more than before the mark")
}

// Every part of a split flush, and every half of a part refused with 413,
// carries the mark on each request event it holds.
func TestMarkSurvivesSplitAndHalving(t *testing.T) {
	smallParts(t, 32<<10)
	f := newLimitIngest(t, 9<<10, appMaxRaw) // under a part's gzip size: refused, then halved
	f.keep = true
	a := floodApp(t, f.srv.URL)
	a.requestEvents.maxRows = 400
	rng := rand.New(rand.NewSource(3))
	for i := range 450 {
		r := floodRow(i, 450, rng, randomText(rng, 200))
		r.ClientIP = fmt.Sprintf("10.3.0.%d", i%90)
		a.RecordRequestEvent(r)
	}
	halved := counterValue(metricSplitBodies)
	require.NoError(t, shipFlush(t, a))
	require.Greater(t, counterValue(metricSplitBodies), halved, "precondition: a part was halved")
	require.Greater(t, len(f.raws()), 4)
	rows := requireShippedMarks(t, f.raws(), 50)
	require.Equal(t, 400, rows)
}

func requireShippedMarks(t *testing.T, raws [][]byte, want int) (rows int) {
	t.Helper()
	ids := map[uint64]bool{}
	kept := 0
	for _, raw := range raws {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var r struct {
				Type    string `json:"_type"`
				Refused int    `json:"window_refused"`
				Kept    int    `json:"window_kept"`
				ID      uint64 `json:"window_id"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			if r.Type == "request_event" {
				rows++
				require.Equal(t, want, r.Refused)
				ids[r.ID], kept = true, r.Kept
			}
		}
	}
	require.Len(t, ids, 1)
	require.Equal(t, rows, kept)
	return rows
}

// The drain a retired app does after a reload (deliverRetiredHTTP) marks its
// own window too.
func TestMarkSurvivesTheRetiredDrain(t *testing.T) {
	f := newLimitIngest(t, 1<<20, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	a.requestEvents.maxRows = 5
	record := func(n int) {
		for i := range n {
			a.RecordRequestEvent(floodRow(i, n, rand.New(rand.NewSource(1)), "ua"))
		}
	}
	record(8)
	parts, _, _, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	require.Equal(t, 5, requireShippedMarks(t, [][]byte{inflate(t, parts[0].body)}, 3))
	record(9)
	parts, _, _, ok = a.drainAndEncodeParts(true)
	require.True(t, ok)
	require.Equal(t, 5, requireShippedMarks(t, [][]byte{inflate(t, parts[0].body)}, 4))
}

func shipFlush(t *testing.T, a *StatsApp) error {
	t.Helper()
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	return a.shipParts(t.Context(), t.Context(), newShipJob(parts, 0, health))
}

// refusedFlood plays ten quiet windows and one with a flood through the real
// recorder and encoder, and returns the bodies as shipped. The app replays
// them through its own ingest and decision (its test fixture
// test/fixtures/analytics/refused_window_flood.ndjson.gz, written by this
// test with APX_REFUSED_FLOOD_OUT set).
//
//   - 198.51.100.1-50: ordinary visitors, 60 errors early and 60 successes
//     late in the flood window.
//   - 198.51.100.61-65: the same visitors' errors fall in the last quiet
//     window, and every success in the flood window is refused.
//   - 203.0.113.1: an error flood through every window.
//   - 203.0.113.2: an error flood in the flood window alone.
//   - 203.0.113.3: a WAF attacker that also scans paths, flood window alone.
//   - 203.0.113.4: a scanner that probes paths, flood window alone.
//   - 203.0.113.5: curl through every window, 203.0.113.6: in the flood
//     window alone.
func refusedFlood(t *testing.T) (bodies [][]byte, overflow uint64) {
	a := floodApp(t, "http://127.0.0.1:0")
	const maxRows, window = 5_200, 30_000
	a.requestEvents.maxRows = maxRows
	rng := rand.New(rand.NewSource(11))
	const browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
	type ev struct {
		ms           int
		ip, path, ua string
		status       uint16
	}
	base, seq := int64(floodTsMs), 0
	a.requestEvents.startMs = base
	a.requestEvents.nowMs = func() int64 { return base + window }
	flush := func(evs []ev) {
		slices.SortStableFunc(evs, func(x, y ev) int { return x.ms - y.ms })
		for _, e := range evs {
			seq++
			r := floodRow(seq, 1, rng, e.ua)
			r.ClientIP, r.Path, r.PathBucket, r.Status = e.ip, e.path, pathBucket(e.path), e.status
			r.TsUnixMs = base + int64(e.ms)
			r.TsUnixSec = uint32(r.TsUnixMs / 1000)
			a.RecordRequestEvent(r)
		}
		a.requestEvents.mu.Lock()
		overflow += a.requestEvents.overflow
		a.requestEvents.mu.Unlock()
		parts, _, _, ok := a.drainAndEncodeParts(false)
		require.True(t, ok)
		for _, p := range parts {
			bodies = append(bodies, inflate(t, p.body))
		}
		base += window
	}
	spread := func(evs []ev, n, from, to int, e ev) []ev {
		for i := range n {
			e.ms = from + (to-from)*i/n
			evs = append(evs, e)
		}
		return evs
	}
	always := func() (evs []ev) {
		evs = spread(evs, 12, 0, window, ev{ip: "203.0.113.1", path: "/login", ua: browser, status: 404})
		return spread(evs, 4, 0, window, ev{ip: "203.0.113.5", path: "/", ua: "curl/8.7.1", status: 200})
	}
	for w := range 10 {
		evs := always()
		if w == 9 {
			for v := 61; v <= 65; v++ {
				evs = spread(evs, 60, 20_000, window, ev{ip: fmt.Sprintf("198.51.100.%d", v), path: "/old", ua: browser, status: 404})
			}
		}
		flush(evs)
	}

	evs := always()
	for v := 1; v <= 65; v++ {
		ip := fmt.Sprintf("198.51.100.%d", v)
		if v <= 50 {
			evs = spread(evs, 60, v, 8_000+v, ev{ip: ip, path: "/old", ua: browser, status: 404})
			evs = spread(evs, 60, 11_000+v, window, ev{ip: ip, path: "/new", ua: browser, status: 200})
		} else if v > 60 {
			evs = spread(evs, 60, 20_000+v, window, ev{ip: ip, path: "/new", ua: browser, status: 200})
		}
	}
	evs = spread(evs, 70, 0, 10_000, ev{ip: "203.0.113.2", path: "/login", ua: browser, status: 404})
	evs = spread(evs, 20, 0, 10_000, ev{ip: "203.0.113.6", path: "/", ua: "curl/8.7.1", status: 200})
	for i := range 25 {
		evs = append(evs, ev{ms: i * 100, ip: "203.0.113.3", path: fmt.Sprintf("/admin-%c", 'a'+i), ua: browser, status: 404},
			ev{ms: i * 100, ip: "203.0.113.4", path: fmt.Sprintf("/backup-%c", 'a'+i), ua: browser, status: 404})
	}
	for i := range 6_000 { // the flood: one request each
		evs = append(evs, ev{ms: 6_000 + 4*i, ip: fmt.Sprintf("10.%d.%d.%d", i/62_500, i/250%250, i%250), path: "/", ua: browser, status: 200})
	}
	for _, rule := range []uint32{930100, 932100, 933100, 941100, 942100} {
		for i := range 5 {
			a.RecordCorazaDetection(corazaDetection{TsUnixSec: uint32(base/1000) + 2, VhostID: 3, RuleID: rule, Severity: "CRITICAL",
				TxID: fmt.Sprintf("w%d", i), RequestURI: "/a", RequestMethod: "GET", ClientIP: "203.0.113.3"})
		}
	}
	a.RecordCorazaDetection(corazaDetection{TsUnixSec: uint32(base/1000) + 2, VhostID: 3, RuleID: 913100, Severity: "CRITICAL",
		Tags: []string{"attack-reputation-scanner"}, TxID: "s1", RequestURI: "/b", RequestMethod: "GET", ClientIP: "203.0.113.4"})
	flush(evs)
	return bodies, overflow
}

func TestRefusedFloodMarksOnlyItsWindow(t *testing.T) {
	bodies, overflow := refusedFlood(t)
	require.Positive(t, overflow)
	require.Len(t, bodies, 11)
	kept := map[string][2]int{} // ip -> errors, successes that arrived
	for w, raw := range bodies {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var r struct {
				Type      string `json:"_type"`
				IP        string `json:"client_ip"`
				Status    int    `json:"status"`
				Refused   uint64 `json:"window_refused"`
				RefusedOK uint64 `json:"window_refused_ok"`
				StartMs   int64  `json:"window_start_ms"`
				EndMs     int64  `json:"window_end_ms"`
				Kept      int    `json:"window_kept"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			if r.Type != "request_event" {
				continue
			}
			if w == 10 {
				require.Equal(t, overflow, r.Refused)
				require.Equal(t, overflow-6, r.RefusedOK) // six of the login flood's errors were refused
				require.Equal(t, [3]int64{floodTsMs + 300_000, floodTsMs + 330_000, 5_200}, [3]int64{r.StartMs, r.EndMs, int64(r.Kept)})
			} else {
				require.Zero(t, r.Refused)
			}
			k := kept[r.IP]
			if r.Status == 404 {
				k[0]++
			} else {
				k[1]++
			}
			kept[r.IP] = k
		}
	}
	// The fault the mark is for: what arrived makes most ordinary visitors
	// look like an error flood.
	flagged := 0
	for v := 1; v <= 50; v++ {
		if k := kept[fmt.Sprintf("198.51.100.%d", v)]; k[0] >= 50 && 5*k[0] >= 4*(k[0]+k[1]) {
			flagged++
		}
	}
	require.GreaterOrEqual(t, flagged, 30)
	for v := 61; v <= 65; v++ {
		require.Equal(t, [2]int{60, 0}, kept[fmt.Sprintf("198.51.100.%d", v)])
	}

	if out := os.Getenv("APX_REFUSED_FLOOD_OUT"); out != "" {
		require.NoError(t, os.MkdirAll(filepath.Dir(out), 0o755))
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, err := zw.Write(bytes.Join(bodies, nil))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		require.NoError(t, os.WriteFile(out, b.Bytes(), 0o644))
	}
}

func BenchmarkRequestEventRecord(b *testing.B) {
	for _, c := range []struct {
		name string
		cap  int
	}{{"kept", 1 << 30}, {"refused", 1}} {
		b.Run(c.name, func(b *testing.B) {
			g := newMemGovernor(1<<40, stubRSS(0), nil)
			r := newRequestEventRecorderV2(c.cap, 2000, g)
			row := floodRow(1, 2, rand.New(rand.NewSource(1)), "Mozilla/5.0")
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if c.cap > 1 && i%100_000 == 0 {
					b.StopTimer()
					r.drain()
					b.StartTimer()
				}
				r.record(row)
			}
		})
	}
}

// A drain of a full buffer, with and without the marking pass.
func BenchmarkRequestEventDrain(b *testing.B) {
	for _, refused := range []uint64{0, 5} {
		b.Run(fmt.Sprintf("refused=%d", refused), func(b *testing.B) {
			rows := make([]requestEventRow, 200_000)
			r := newRequestEventRecorderV2(len(rows), 2000, nil)
			for i := 0; i < b.N; i++ {
				r.rows, r.overflow = rows, refused
				r.drain()
			}
		})
	}
}
