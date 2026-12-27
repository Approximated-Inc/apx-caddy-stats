package apxstats

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// These tests use only what main has too, so each can be run against it.

const (
	appMaxBody = 16 << 20 // the app's @max_body_bytes
	appMaxRaw  = 64 << 20 // and @max_decompressed_bytes
	floodTsMs  = 1798328869000
)

// limitIngest mirrors the app's ingest limits: a body over maxBody bytes, or
// over maxRaw inflated, is a 413 before any row is kept (read_full_body and
// safe_gunzip run before decode). It hashes every accepted row, so a row
// stored twice shows.
type limitIngest struct {
	srv             *httptest.Server
	maxBody, maxRaw int
	// status, when set, sees the nth POST (from 1) once its body is read and
	// answers it instead unless it returns 0.
	status func(n int, r *http.Request) int
	// fits, when set, sees the inflated body of a POST within the limits and
	// answers it instead unless it returns 0.
	fits func(raw []byte) int
	// stored, when set, runs after the nth POST's rows are kept and before
	// it is answered: an ingest slow to answer what it already took.
	stored func(n int)
	keep   bool // keep each accepted body, for raws

	mu       sync.Mutex
	posts    int
	accepted []limitBody
	refused  int
	seen     map[uint64]int
}

type limitBody struct {
	gz, raw, rows int
	types         map[string]int
	body          []byte // inflated, only with keep
	post          int    // which POST stored it
}

func newLimitIngest(t *testing.T, maxBody, maxRaw int) *limitIngest {
	t.Helper()
	f := &limitIngest{maxBody: maxBody, maxRaw: maxRaw, seen: map[uint64]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *limitIngest) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, int64(f.maxBody)+1))
	_, _ = io.Copy(io.Discard, r.Body)
	f.mu.Lock()
	f.posts++
	n := f.posts
	f.mu.Unlock()
	if f.status != nil {
		if s := f.status(n, r); s != 0 {
			w.WriteHeader(s)
			return
		}
	}
	if len(body) > f.maxBody {
		f.refuse(w)
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(zr, int64(f.maxRaw)+1))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	if len(raw) > f.maxRaw {
		f.refuse(w)
		return
	}
	if f.fits != nil {
		if s := f.fits(raw); s != 0 {
			w.WriteHeader(s)
			return
		}
	}
	b := limitBody{gz: len(body), raw: len(raw), types: map[string]int{}, post: n}
	if f.keep {
		b.body = raw
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		h := fnv.New64a()
		_, _ = h.Write(line)
		f.seen[h.Sum64()]++
		b.rows++
		b.types[rowType(line)]++
	}
	f.accepted = append(f.accepted, b)
	if f.stored != nil {
		f.mu.Unlock()
		f.stored(n)
		f.mu.Lock()
	}
	w.WriteHeader(204)
}

func (f *limitIngest) refuse(w http.ResponseWriter) {
	f.mu.Lock()
	f.refused++
	f.mu.Unlock()
	w.WriteHeader(http.StatusRequestEntityTooLarge)
}

func rowType(line []byte) string {
	const key = `"_type":"`
	i := bytes.Index(line, []byte(key))
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	return string(rest[:bytes.IndexByte(rest, '"')])
}

// rowsOnce returns the rows accepted and fails on any row accepted twice.
func (f *limitIngest) rowsOnce(t *testing.T) int {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, n := range f.seen {
		require.Equal(t, 1, n, "a row was stored twice")
		total += n
	}
	return total
}

// raws returns the accepted bodies inflated, in order (needs keep).
func (f *limitIngest) raws() [][]byte {
	var out [][]byte
	for _, b := range f.bodies() {
		out = append(out, b.body)
	}
	return out
}

func (f *limitIngest) bodies() []limitBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]limitBody(nil), f.accepted...)
}

// floodApp is a mode_v2 app with the fleet's request-event cap and nothing
// else buffered, so a flush holds only the rows a test records.
func floodApp(t *testing.T, url string) *StatsApp {
	t.Helper()
	resetChallengeLoss(t)
	drainNodeStateRows()
	a := newTestApp(t, url, "key", func(a *StatsApp) {
		a.ProxyServerIDValue = 9730000
		a.Ingest.TimeoutMs = 60_000
		a.Ingest.RequestEvents = &RequestEventsConfig{Enabled: true, ModeV2: true, MaxRows: 200_000, BlockedSampleThreshold: 2000}
	})
	a.client.Timeout = 0
	return a
}

// floodRow is the reproduction's upstream 404 from one of two addresses over
// a 30 s window, with a distinct request id.
func floodRow(i, n int, rng *rand.Rand, ua string) requestEventRow {
	r := requestEventRow{
		V2: true, MachineID: "verify", MachineSeq: uint64(i), VhostID: 3,
		ClientIP: []string{"192.0.2.7", "2001:db8::4"}[i%2], ForwardedIP: "::",
		Method: "GET", Path: fmt.Sprintf("/catalog/item/%d", 1000000+i),
		Status: 404, HTTPVersion: "HTTP/2.0", UA: ua, Origin: "upstream",
		BytesIn: 300, BytesOut: uint64(i + 50), DurationUs: 12345, Disposition: dispServed,
	}
	r.PathBucket = pathBucket(r.Path)
	r.TsUnixMs = floodTsMs + int64(i*30000/n)
	r.TsUnixSec = uint32(r.TsUnixMs / 1000)
	r.RequestID = fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x", rng.Uint32(), rng.Intn(65536), rng.Intn(4096), rng.Intn(4096), rng.Uint64()&0xffffffffffff)
	return r
}

// recordWireFlood records n rows with 480-byte varying ASCII user agents
// (the 40,815-row reproduction, seed 99).
func recordWireFlood(a *StatsApp, n int) {
	rng := rand.New(rand.NewSource(99))
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
	ua := make([]byte, 480)
	for i := 1; i <= n; i++ {
		for j := range ua {
			ua[j] = alphabet[rng.Intn(64)]
		}
		a.RecordRequestEvent(floodRow(i, n, rng, string(ua)))
	}
}

// recordEvidenceFlood records n rows with a fixed 260-byte user agent (the
// 93,000-row reproduction, here with no memory pressure to sample it).
func recordEvidenceFlood(a *StatsApp, n int) {
	rng := rand.New(rand.NewSource(99))
	ua := strings.Repeat("a", 260)
	for i := 1; i <= n; i++ {
		a.RecordRequestEvent(floodRow(i, n, rng, ua))
	}
}

// requireDelivered checks every row arrived once, nothing was dropped and
// no body was refused.
func requireDelivered(t *testing.T, a *StatsApp, f *limitIngest, rows int) []limitBody {
	t.Helper()
	require.Zero(t, a.Dropped(), "rows dropped")
	require.Equal(t, rows, f.rowsOnce(t))
	require.Zero(t, f.refused, "a body was refused as too large")
	return f.bodies()
}

func TestWireFlood40815RowsShipsUnderBothLimits(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 40_815)
	a.flushBatch(0, false)
	require.Len(t, requireDelivered(t, a, f, 40_815), 1, "it fits: the one body main sends")
}

// One body of floodGzipFit rows is the largest that fits 16 MiB gzipped;
// one more row crosses it.
const floodGzipFit = 40_829

func TestGzipLimitExactBoundary(t *testing.T) {
	sizes := map[int]int{}
	for _, n := range []int{floodGzipFit, floodGzipFit + 1} {
		a := floodApp(t, "http://not-used.invalid")
		recordWireFlood(a, n)
		rows, _ := drained(a.requestEvents)
		body, err := encodeBatchWith(batchParts{}, a.ProxyServerIDValue, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, pieces(rows))
		require.NoError(t, err)
		sizes[n] = len(body)
	}
	require.LessOrEqual(t, sizes[floodGzipFit], appMaxBody, "precondition: fits as one body")
	require.Greater(t, sizes[floodGzipFit+1], appMaxBody, "precondition: one row more does not")

	// What fits goes as the one body main sends: a second POST would only
	// spend the app's batch rate limit.
	for n, bodies := range map[int]int{floodGzipFit: 1, floodGzipFit + 1: 2} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			f := newLimitIngest(t, appMaxBody, appMaxRaw)
			a := floodApp(t, f.srv.URL)
			recordWireFlood(a, n)
			a.flushBatch(0, false)
			require.Len(t, requireDelivered(t, a, f, n), bodies)
		})
	}
}

func TestEvidenceFlood93000RowsShipsUnderBothLimits(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordEvidenceFlood(a, 93_000)
	a.flushBatch(0, false)
	requireDelivered(t, a, f, 93_000)
	require.Zero(t, f.refused)
}

// rawFloodRows returns rows whose encoded flush inflates to exactly target
// bytes: equal rows, the last one's path stretched by the remainder.
func rawFloodRows(t *testing.T, ps uint32, target int) []requestEventRow {
	t.Helper()
	row := func(i int) requestEventRow {
		return requestEventRow{
			V2: true, MachineID: "verify", MachineSeq: 7, VhostID: 3, ClientIP: "192.0.2.7",
			ForwardedIP: "::", Method: "GET", Path: fmt.Sprintf("/catalog/item/%07d/%s", i, strings.Repeat("x", 900)),
			PathBucket: "/catalog/item/*", Status: 404, HTTPVersion: "HTTP/2.0", UA: strings.Repeat("a", 180),
			Origin: "upstream", BytesIn: 300, BytesOut: 50, DurationUs: 12345, Disposition: dispServed,
			TsUnixMs: floodTsMs, TsUnixSec: uint32(floodTsMs / 1000), SampleRate: 1,
			RequestID: fmt.Sprintf("e40b1452-1fab-4a15-ab12-%012x", i),
		}
	}
	inflated := func(rows []requestEventRow) int {
		body, err := encodeBatchWith(batchParts{}, ps, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, pieces(rows))
		require.NoError(t, err)
		zr, err := gzip.NewReader(bytes.NewReader(body))
		require.NoError(t, err)
		n, err := io.Copy(io.Discard, zr)
		require.NoError(t, err)
		return int(n)
	}
	per := inflated([]requestEventRow{row(1)})
	n := target / per
	rows := make([]requestEventRow, n)
	for i := range rows {
		rows[i] = row(i + 1)
	}
	rows[n-1].Path += strings.Repeat("x", target-n*per)
	require.Equal(t, target, inflated(rows), "precondition: exact inflated size")
	return rows
}

func TestRawLimitExactBoundary(t *testing.T) {
	for target, bodies := range map[int]int{appMaxRaw: 1, appMaxRaw + 1: 2} {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			f := newLimitIngest(t, appMaxBody, appMaxRaw)
			a := floodApp(t, f.srv.URL)
			rows := rawFloodRows(t, a.ProxyServerIDValue, target)
			for _, r := range rows {
				a.RecordRequestEvent(r)
			}
			a.flushBatch(0, false)
			require.Len(t, requireDelivered(t, a, f, len(rows)), bodies)
		})
	}
}

// An ingest whose limit is under a split flush's parts: each part refused
// is halved until the halves fit. Nothing is stored twice or lost.
func TestTooLargeBodyIsHalvedUntilItFits(t *testing.T) {
	smallParts(t, 256<<10)
	f := newLimitIngest(t, 64<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 500)
	a.flushBatch(0, false)
	require.Zero(t, a.Dropped())
	require.Equal(t, 500, f.rowsOnce(t))
	require.Positive(t, f.refused)
}

// A row too large for any body (possible only with a fake limit this
// small: the plugin bounds every field far under 16 MiB) is halved down to
// itself and lost with every part after it. The rows before it arrive, and
// only the refused row is counted as too large.
func TestTooLargeRowLosesItselfAndTheRest(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	huge := make([]byte, 200<<10)
	for i := range huge {
		huge[i] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"[rng.Intn(64)]
	}
	for name, tc := range map[string]struct {
		ip              string
		arrive, dropped int
	}{
		"last in ship order":  {ip: "2001:db8::4", arrive: 200, dropped: 1},
		"first in ship order": {ip: "0.0.0.1", arrive: 0, dropped: 201},
	} {
		t.Run(name, func(t *testing.T) {
			smallParts(t, 32<<10)
			f := newLimitIngest(t, 64<<10, appMaxRaw)
			a := floodApp(t, f.srv.URL)
			recordWireFlood(a, 200)
			big := floodRow(201, 201, rng, "huge")
			big.Path, big.ClientIP = "/"+string(huge), tc.ip
			a.RecordRequestEvent(big)
			before := counterValue(metricTooLargeRows)
			a.flushBatch(0, false)
			require.EqualValues(t, tc.dropped, a.Dropped())
			require.Equal(t, tc.arrive, f.rowsOnce(t))
			require.Equal(t, before+1, counterValue(metricTooLargeRows))
		})
	}
}
