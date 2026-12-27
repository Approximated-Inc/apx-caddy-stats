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
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func served(ip string, status uint16) requestEventRow {
	return requestEventRow{V2: true, Disposition: dispServed, ClientIP: ip, Status: status}
}

func weightOf(rows []requestEventRow, match func(requestEventRow) bool) (n int, weight float64) {
	for _, x := range rows {
		if match(x) {
			n++
			weight += float64(x.SampleRate)
		}
	}
	return n, weight
}

func is(ip string, status uint16) func(requestEventRow) bool {
	return func(x requestEventRow) bool { return x.ClientIP == ip && x.Status == status }
}

// A full buffer thins its window evenly: early and late requests keep their
// weight. Refusing the end lost the late ones.
func TestFullBufferThinsTheWholeWindow(t *testing.T) {
	const maxRows = 8_000
	r := newRequestEventRecorderV2(maxRows, 2000, nil)
	for i := range 40_000 {
		status := uint16(404)
		if i >= 20_000 {
			status = 200
		}
		r.record(served("a", status))
		require.LessOrEqual(t, len(r.rows), maxRows+1)
	}
	rows, overflow := r.drain()
	require.Zero(t, overflow)
	require.Greater(t, len(rows), maxRows/4)
	for _, status := range []uint16{404, 200} {
		// 20,000 requests at a rate of 16 are off by 550 (one sd).
		_, weight := weightOf(rows, is("a", status))
		require.InDelta(t, 20_000, weight, 4_000, "%d", status)
	}
}

// Dropping every second row would keep one kind of a client that alternates.
func TestThinningKeepsBothKindsOfAnAlternatingClient(t *testing.T) {
	r := newRequestEventRecorderV2(8_000, 2000, nil)
	for i := range 12_000 {
		r.record(served("a", []uint16{404, 200}[i%2]))
	}
	rows, _ := r.drain()
	for _, status := range []uint16{404, 200} {
		_, weight := weightOf(rows, is("a", status))
		require.InDelta(t, 6_000, weight, 700, "%d", status)
	}
}

// The request that finds the buffer full is thinned like the rest.
func TestTheRequestThatFillsTheBufferIsHalvedToo(t *testing.T) {
	total := 0.0
	for range 5_000 {
		r := newRequestEventRecorderV2(1, 2000, nil)
		r.record(served("a", 200))
		r.record(served("a", 200))
		rows, _ := r.drain()
		_, weight := weightOf(rows, is("a", 200))
		total += weight
	}
	require.InDelta(t, 10_000, total, 800)
}

// Every served row of a window has the same rate, also when the flush comes
// in the middle of a halving.
func TestDrainFinishesAHalving(t *testing.T) {
	for _, extra := range []int{1, 2, 40, 100} {
		r := newRequestEventRecorderV2(6_400, 2000, nil)
		for range 6_400 + extra {
			r.record(served("a", 200))
		}
		require.Equal(t, extra < 100, r.thinning, "precondition")
		rows, _ := r.drain()
		require.InDelta(t, 3_200, len(rows), 400)
		for _, x := range rows {
			require.Equal(t, uint16(2), x.SampleRate)
			require.Equal(t, "a", x.ClientIP)
		}
	}
}

// Requests wait on the recorder's lock: none halves more than thinStep rows,
// and every row is halved once.
func TestHalvingRunsInSteps(t *testing.T) {
	const maxRows = 64_000
	r := newRequestEventRecorderV2(maxRows, 2000, nil)
	for range maxRows {
		r.record(served("a", 200))
	}
	require.False(t, r.thinning)
	for i := 1; i < maxRows/thinStep; i++ {
		r.record(served("a", 200))
		require.True(t, r.thinning)
		require.Equal(t, 2, r.every)
		require.Equal(t, i*thinStep, r.r)
		require.LessOrEqual(t, r.w, r.r, "new rows go to the freed places")
		require.Len(t, r.rows, maxRows)
	}
	// Dropped rows are gone at once, or their strings would stay in memory.
	for _, x := range r.rows[r.w:r.r] {
		require.Equal(t, requestEventRow{}, x)
	}
	r.record(served("a", 200))
	require.False(t, r.thinning)
	require.Equal(t, 2, r.every)
}

func heldBytes(r *requestEventRecorder) (n int) {
	for i := range r.rows {
		if !r.thinning || i < r.w || i >= r.r {
			n += requestEventRowBytes(&r.rows[i])
		}
	}
	return n
}

// The governor holds the bytes of the buffered rows and no others, in and
// after a halving, and none after the flush.
func TestThinningReleasesItsBytes(t *testing.T) {
	g := newMemGovernor(256<<20, stubRSS(0), nil)
	r := newRequestEventRecorderV2(2_000, 2000, g)
	for i := range 20_000 {
		r.record(requestEventRow{Disposition: dispServed, UA: "agent", Path: fmt.Sprint("/", i)})
		if i%97 == 0 {
			require.Equal(t, heldBytes(r), r.reservedBytes)
			require.EqualValues(t, r.reservedBytes, g.bufferBytes.Load())
		}
	}
	r.drain()
	require.Zero(t, g.bufferBytes.Load())
	require.Zero(t, r.reservedBytes)
}

// Memory short for other reasons and a nearly empty buffer: there is nothing
// to free, so the buffer keeps its floor, complete, and thins past it.
func TestMemoryShortElsewhereKeepsTheFloor(t *testing.T) {
	const ram = 256 << 20
	const floor = 4 << 20
	n := requestEventRowBytes(&requestEventRow{Disposition: dispServed})
	for name, short := range map[string]func() *memGovernor{
		"process over its ceiling": func() *memGovernor { return newMemGovernor(ram, stubRSS(ram), nil) },
		"others hold the share": func() *memGovernor {
			g := newMemGovernor(ram, stubRSS(0), nil)
			require.True(t, g.tryReserve(int(g.shareBudget)))
			return g
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRequestEventRecorderV2(200_000, 2000, short())
			for range floor / n {
				r.record(served("", 200))
			}
			require.Equal(t, 1, r.every)
			for range 10 * floor / n {
				r.record(served("", 200))
				require.LessOrEqual(t, r.reservedBytes, floor+n)
			}
			rows, overflow := r.drain()
			require.Zero(t, overflow)
			_, weight := weightOf(rows, is("", 200))
			require.InEpsilon(t, 11*(floor/n), weight, 0.1)
		})
	}
}

// Request rows leave a part of the governed share to WAF detections and
// domain health, which are refused past it.
func TestThinningLeavesRoomForOtherBuffers(t *testing.T) {
	g := newMemGovernor(256<<20, stubRSS(0), nil)
	r := newRequestEventRecorderV2(1<<30, 2000, g)
	row := served("a", 200)
	row.UA = string(make([]byte, 4096))
	for range 60_000 {
		r.record(row)
	}
	require.Greater(t, r.every, 1, "precondition")
	require.LessOrEqual(t, float64(g.bufferBytes.Load()), growthPressureLimit*float64(g.shareBudget)+8192)
	require.True(t, g.tryReserve(int(0.1*float64(g.shareBudget))))

	// What they take the request rows give up, though the buffer was larger.
	others := int(0.3 * float64(g.shareBudget))
	g.bufferBytes.Add(int64(others))
	for range 60_000 { // the first halvings bring it down
		r.record(row)
	}
	most := int64(0)
	for range 400_000 {
		r.record(row)
		most = max(most, g.bufferBytes.Load())
	}
	require.LessOrEqual(t, float64(most), growthPressureLimit*float64(g.shareBudget)+8192)
}

// While the process is short of memory the buffer refills to the size it had
// and never past it, and uses what a halving freed.
func TestShortMemoryStopsTheBufferGrowing(t *testing.T) {
	const ram = 256 << 20
	rss := uint64(0)
	g := newMemGovernor(ram, func() (uint64, bool) { return rss, true }, nil)
	r := newRequestEventRecorderV2(1<<30, 2000, g)
	row := served("a", 200)
	row.UA = string(make([]byte, 1024))
	for range 20_000 {
		r.record(row)
	}
	require.Equal(t, 1, r.every)
	peak := r.reservedBytes
	require.Greater(t, float64(peak), 2*bufferFloorFraction*ram, "precondition")
	rss = g.rssCeiling * 98 / 100
	g.refreshRSS()
	refilled := 0
	for range 50_000 {
		r.record(row)
		require.LessOrEqual(t, r.reservedBytes, peak)
		if r.every == 2 {
			refilled = max(refilled, r.reservedBytes)
		}
	}
	require.Greater(t, refilled, peak*9/10)
	require.Equal(t, 4, r.every)

	// The size of an earlier window is no claim on the next.
	r.drain()
	for range 20_000 {
		r.record(row)
		require.LessOrEqual(t, r.reservedBytes, int(bufferFloorFraction*ram)+2048)
	}
}

// The Abuse Monitor looks for each of its own test requests.
func TestTestRequestsAreNeverThinned(t *testing.T) {
	r := newRequestEventRecorderV2(1_000, 2000, nil)
	for i := range 50_000 {
		row := served("a", 200)
		row.TestRequest = i%1_000 == 0
		r.record(row)
	}
	rows, _ := r.drain()
	n, weight := weightOf(rows, func(x requestEventRow) bool { return x.TestRequest })
	require.Equal(t, 50, n)
	require.EqualValues(t, 50, weight)
}

// A blocked flood is sampled by number already: its rows weigh what both
// rates leave of it.
func TestThinningOnTopOfTheBlockedSampler(t *testing.T) {
	r := newRequestEventRecorderV2(3_000, 2000, nil)
	for i := range 60_000 {
		r.record(served("ok", 200))
		if i%3 > 0 {
			r.record(requestEventRow{V2: true, Disposition: dispWafBlocked, ClientIP: "blocked", Status: 403})
		}
	}
	require.GreaterOrEqual(t, r.every, 16, "precondition")
	rows, _ := r.drain()
	_, ok := weightOf(rows, is("ok", 200))
	_, blocked := weightOf(rows, is("blocked", 403))
	require.InEpsilon(t, 60_000, ok, 0.2)
	require.InEpsilon(t, 40_000, blocked, 0.3)

	// The blocked sampler's rate is the larger one.
	r = newRequestEventRecorderV2(40_000, 2000, nil)
	for range 60_000 {
		r.record(served("ok", 200))
	}
	for range 40_000 {
		r.record(requestEventRow{V2: true, Disposition: dispWafBlocked, ClientIP: "blocked", Status: 403})
	}
	require.Equal(t, 2, r.every, "precondition")
	rows, _ = r.drain()
	_, blocked = weightOf(rows, is("blocked", 403))
	require.InEpsilon(t, 40_000, blocked, 0.05)
}

// SampleRate is 16 bits on the wire. At the last rate it can hold a row that
// doesn't fit is refused and counted.
func TestThinningStopsAtTheLargestRate(t *testing.T) {
	require.Equal(t, uint16(65535), doubled(40_000))
	require.Equal(t, uint16(65534), doubled(32_767))
	r := newRequestEventRecorderV2(1, 2000, nil)
	r.every = maxEvery / 2
	for range 100 * maxEvery {
		r.record(served("a", 200))
	}
	require.Equal(t, maxEvery, r.every)
	rows, overflow := r.drain()
	require.Positive(t, overflow)
	require.LessOrEqual(t, len(rows), 2)
	for _, x := range rows {
		require.Equal(t, uint16(maxEvery), x.SampleRate)
	}
}

// Flushes while requests are recorded: no request is lost or counted twice
// beyond what sampling allows.
func TestConcurrentDrainsWhileThinning(t *testing.T) {
	r := newRequestEventRecorderV2(2_000, 2000, newMemGovernor(256<<20, stubRSS(0), nil))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50_000 {
				r.record(served("a", 200))
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	total := 0.0
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		rows, overflow := r.drain()
		require.Zero(t, overflow)
		n, weight := weightOf(rows, is("a", 200))
		require.Equal(t, len(rows), n)
		total += weight
	}
	require.InEpsilon(t, 400_000, total, 0.3)
	require.Zero(t, r.gov.bufferBytes.Load())
}

const (
	floodMaxRows = 1_000
	floodWindow  = 30_000
)

// thinnedFlood plays ten quiet windows and one with a flood through the real
// recorder and encoder, and returns the bodies as shipped. The app replays
// them through its own ingest and decision (its test fixture
// test/fixtures/analytics/thinned_window_flood.ndjson.gz, written by
// TestThinnedFloodShipsAnEvenSample with APX_THINNED_FLOOD_OUT set).
//
//   - 198.51.100.1-50: ordinary visitors, 60 errors early and 60 successes
//     late in the flood window.
//   - 198.51.100.61-90: the same visitors' errors fall in the last quiet
//     window and their successes in the flood window.
//   - 203.0.113.1: an error flood through every window.
//   - 203.0.113.2: an error flood in the flood window alone.
//   - 203.0.113.3: a WAF attacker that also scans paths, flood window alone.
//   - 203.0.113.4: a scanner that probes paths, flood window alone.
//   - 203.0.113.5: curl through every window.
func thinnedFlood(t *testing.T) (bodies [][]byte) {
	a := floodApp(t, "http://127.0.0.1:0")
	a.requestEvents.maxRows = floodMaxRows
	rng := rand.New(rand.NewSource(11))
	const browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
	type ev struct {
		ms           int
		ip, path, ua string
		status       uint16
	}
	base, seq := int64(floodTsMs), 0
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
		parts, _, _, ok := a.drainAndEncodeParts(false)
		require.True(t, ok)
		for _, p := range parts {
			bodies = append(bodies, inflate(t, p.body))
		}
		base += floodWindow
	}
	spread := func(evs []ev, n, from, to int, e ev) []ev {
		for i := range n {
			e.ms = from + (to-from)*i/n
			evs = append(evs, e)
		}
		return evs
	}
	always := func() (evs []ev) {
		evs = spread(evs, 40, 0, floodWindow, ev{ip: "203.0.113.1", path: "/login", ua: browser, status: 404})
		return spread(evs, 40, 0, floodWindow, ev{ip: "203.0.113.5", path: "/", ua: "curl/8.7.1", status: 200})
	}
	old, good := ev{path: "/old", ua: browser, status: 404}, ev{path: "/new", ua: browser, status: 200}
	visitor := func(e ev, v int) ev { e.ip = fmt.Sprintf("198.51.100.%d", v); return e }
	for w := range 10 {
		evs := always()
		if w == 9 {
			a.requestEvents.maxRows = 1 << 30 // this window is complete
			for v := 61; v <= 90; v++ {
				evs = spread(evs, 60, 20_000, floodWindow, visitor(old, v))
			}
		}
		flush(evs)
	}
	a.requestEvents.maxRows = floodMaxRows

	evs := always()
	for v := 1; v <= 90; v++ {
		if v <= 50 {
			evs = spread(evs, 60, v, 8_000+v, visitor(old, v))
			evs = spread(evs, 60, 11_000+v, floodWindow, visitor(good, v))
		} else if v > 60 {
			evs = spread(evs, 60, v, floodWindow, visitor(good, v))
		}
	}
	evs = spread(evs, 1_000, 0, floodWindow, ev{ip: "203.0.113.2", path: "/login", ua: browser, status: 404})
	for i := range 625 {
		path := fmt.Sprintf("-%c%c", 'a'+i/25, 'a'+i%25)
		evs = append(evs, ev{ms: i * 40, ip: "203.0.113.3", path: "/admin" + path, ua: browser, status: 404},
			ev{ms: i * 40, ip: "203.0.113.4", path: "/backup" + path, ua: browser, status: 404})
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
	return bodies
}

func TestThinnedFloodShipsAnEvenSample(t *testing.T) {
	bodies := thinnedFlood(t)
	require.Len(t, bodies, 11)
	weight := map[bool]int{} // of the flood window's visitors, by success
	for w, raw := range bodies {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var r struct {
				Type   string `json:"_type"`
				IP     string `json:"client_ip"`
				Status int    `json:"status"`
				Rate   int    `json:"sample_rate"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			if r.Type != "request_event" {
				continue
			}
			if w < 10 {
				require.LessOrEqual(t, r.Rate, 1)
				continue
			}
			require.GreaterOrEqual(t, r.Rate, 16)
			var last int
			if _, err := fmt.Sscanf(r.IP, "198.51.100.%d", &last); err == nil && last <= 50 {
				weight[r.Status == 200] += r.Rate
			}
		}
	}
	// 3,000 errors and 3,000 successes, off by 210 at a rate of 16.
	require.InDelta(t, 3_000, weight[false], 1_800)
	require.InDelta(t, 3_000, weight[true], 1_800)

	if out := os.Getenv("APX_THINNED_FLOOD_OUT"); out != "" {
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
	row := floodRow(1, 2, rand.New(rand.NewSource(1)), "Mozilla/5.0")
	for _, c := range []struct {
		name    string
		maxRows int
	}{{"kept", 1 << 30}, {"full", 20_000}} {
		b.Run(c.name, func(b *testing.B) {
			r := newRequestEventRecorderV2(c.maxRows, 2000, newMemGovernor(1<<40, stubRSS(0), nil))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if i%200_000 == 0 {
					b.StopTimer()
					r.drain()
					b.StartTimer()
				}
				r.record(row)
			}
		})
	}
	// What a request that halves holds the lock for.
	b.Run("step", func(b *testing.B) {
		rows := make([]requestEventRow, 200_000)
		w, at := 0, len(rows)
		for i := 0; i < b.N; i++ {
			if at+thinStep > len(rows) {
				b.StopTimer()
				for i := range rows {
					rows[i] = row
				}
				w, at = 0, 0
				b.StartTimer()
			}
			w, _ = thinRows(rows, w, at, at+thinStep)
			at += thinStep
		}
	})
}
