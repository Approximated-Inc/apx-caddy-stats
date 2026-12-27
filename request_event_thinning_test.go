package apxstats

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// drained is what a flush gets, in one slice.
func drained(r *requestEventRecorder) (rows []requestEventRow, overflow uint64) {
	in, overflow := r.drain()
	for _, piece := range in {
		rows = append(rows, piece...)
	}
	return rows, overflow
}

func pieces(rows []requestEventRow) requestEventRows {
	return slices.Collect(slices.Chunk(rows, rowChunk))
}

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
		require.LessOrEqual(t, held(r), maxRows)
	}
	rows, overflow := drained(r)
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
	rows, _ := drained(r)
	for _, status := range []uint16{404, 200} {
		_, weight := weightOf(rows, is("a", status))
		require.InDelta(t, 6_000, weight, 700, "%d", status)
	}
}

// The request that finds the buffer full is thinned like the rest.
func TestTheRequestThatFillsTheBufferIsHalvedToo(t *testing.T) {
	total := 0.0
	for range 20_000 {
		r := newRequestEventRecorderV2(1, 2000, nil)
		r.record(served("a", 200))
		r.record(served("a", 200))
		rows, _ := drained(r)
		_, weight := weightOf(rows, is("a", 200))
		total += weight
	}
	require.InDelta(t, 40_000, total, 4_000)
}

// Every served row of a window has the same rate, also when the flush comes
// in the middle of a halving.
func TestDrainFinishesAHalving(t *testing.T) {
	for _, extra := range []int{1, 2, 40, 80} {
		r := newRequestEventRecorderV2(6_400, 2000, nil)
		for range 6_400 + extra {
			r.record(served("a", 200))
		}
		require.True(t, r.thinning, "precondition")
		rows, _ := drained(r)
		require.InDelta(t, 3_200, len(rows), 400)
		for _, x := range rows {
			require.Equal(t, uint16(2), x.SampleRate)
			require.Equal(t, "a", x.ClientIP)
		}
		// The next window starts anew.
		for range 6_400 {
			r.record(served("a", 200))
		}
		require.False(t, r.thinning)
		rows, _ = drained(r)
		require.Len(t, rows, 6_400)
		require.Equal(t, uint16(1), rows[0].SampleRate)
	}
}

// held is the number of rows the recorder would ship now.
func held(r *requestEventRecorder) int { return r.n - (r.r - r.w) }

// Requests wait on the recorder's lock: none halves more than rowChunk rows
// while each step makes room, and every row is halved once.
func TestHalvingRunsInSteps(t *testing.T) {
	const maxRows = 64_000
	r := newRequestEventRecorderV2(maxRows, 2000, nil)
	for range maxRows {
		r.record(served("a", 200))
	}
	require.False(t, r.thinning)
	steps := 0
	for at := 0; at == 0 || r.thinning; steps++ {
		r.record(served("a", 200))
		require.Equal(t, 2, r.every)
		require.LessOrEqual(t, held(r), maxRows)
		if r.thinning {
			require.Equal(t, at+rowChunk, r.r)
			at = r.r
			// What was dropped or moved is gone at once.
			for i := r.w; i < r.r; i++ {
				if r.rows[i/rowChunk] != nil {
					require.Equal(t, requestEventRow{}, *r.rows.at(i))
				}
			}
		}
	}
	require.InDelta(t, maxRows/rowChunk, steps, 20)
	rows, _ := drained(r)
	for _, x := range rows {
		require.Equal(t, uint16(2), x.SampleRate)
	}
}

// The row cap holds at every moment, also when a step of a halving frees
// nothing, as here where the first rows are test requests.
func TestTheRowCapIsNeverPassed(t *testing.T) {
	for _, tests := range []int{0, 64, 640} {
		r := newRequestEventRecorderV2(1_000, 2000, nil)
		for i := range 20_000 {
			row := served("a", 200)
			row.TestRequest = i < tests
			r.record(row)
			require.LessOrEqual(t, held(r), 1_000)
		}
		rows, overflow := drained(r)
		require.LessOrEqual(t, len(rows), 1_000)
		require.Zero(t, overflow)
	}
}

// A body too large is split by IP and then by time, which takes the buffer's
// order for the order of the requests.
func TestThinningKeepsTheOrder(t *testing.T) {
	for i := range 200 {
		r := newRequestEventRecorderV2(1_000, 2000, nil)
		n := 1_000 + 37*i
		for ms := range n {
			row := served("a", 200)
			row.TsUnixMs = int64(ms)
			r.record(row)
		}
		rows, _ := drained(r)
		require.NotEmpty(t, rows)
		require.True(t, slices.IsSortedFunc(rows, func(a, b requestEventRow) int { return int(a.TsUnixMs - b.TsUnixMs) }), "%d", n)
	}
}

// All ordinary rows of one kind weigh the same, however they got their rate:
// sampled by number first and halved then, or the other way round.
func TestARowsRateIsBothRatesMultiplied(t *testing.T) {
	r := newRequestEventRecorderV2(3_000, 2000, nil)
	at := map[int64]int{} // the sampler's rate of each blocked row
	for i := range 30_000 {
		r.record(requestEventRow{V2: true, Disposition: dispWafBlocked, TsUnixMs: int64(i)})
		at[int64(i)] = i/2000 + 1
	}
	every := r.every
	require.Greater(t, every, 1, "precondition")
	rows, _ := drained(r)
	for _, x := range rows {
		require.EqualValues(t, at[x.TsUnixMs]*every, x.SampleRate)
	}
}

// A sampler that keeps every nth row takes one side of a client that
// alternates. Both recorders draw at random.
func TestSamplingByNumberKeepsBothKindsOfAnAlternatingClient(t *testing.T) {
	for name, make := range map[string]func() *requestEventRecorder{
		"legacy": func() *requestEventRecorder { return newRequestEventRecorder(1<<30, 1000, nil) },
		"v2":     func() *requestEventRecorder { return newRequestEventRecorderV2(1<<30, 1000, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var total [2]float64
			for range 40 {
				r := make()
				for i := range 4_000 {
					r.record(requestEventRow{V2: true, Disposition: dispChallengePassedPrior, ClientIP: "a", Status: []uint16{404, 200}[i%2]})
				}
				rows, _ := drained(r)
				for i, status := range []uint16{404, 200} {
					_, weight := weightOf(rows, is("a", status))
					total[i] += weight / 40
				}
			}
			// One run is off by 55 (one sd), the mean of 40 by 9.
			require.InDelta(t, 2_000, total[0], 50)
			require.InDelta(t, 2_000, total[1], 50)
		})
	}
}

func heldBytes(r *requestEventRecorder) (n int) {
	for _, piece := range r.rows {
		if piece != nil {
			n += rowChunk * requestEventRowFixedBytes
			for i := range piece {
				if piece[i].SampleRate > 0 {
					n += heldStringBytes(&piece[i])
				}
			}
		}
	}
	return n
}

// The recorder counts what its buffer holds: whole pieces, used or not, and
// the strings in them. The governor has all of it, in the floor or in the
// share, and nothing after the flush.
func TestTheBufferCountsWhatItHolds(t *testing.T) {
	const ram = 16 << 20
	g := newMemGovernor(ram, stubRSS(0), nil)
	r := newRequestEventRecorderV2(2_000, 2000, g)
	for i := range 20_000 {
		row := requestEventRow{Disposition: dispServed, UA: "agent", Path: fmt.Sprint("/", i)}
		if i > 10_000 {
			row.UA = string(make([]byte, 700))
		}
		r.record(row)
		if i%97 == 0 {
			require.Equal(t, heldBytes(r), r.reservedBytes)
			require.EqualValues(t, r.reservedBytes, g.bufferBytes.Load()+g.floorBytes.Load())
			require.LessOrEqual(t, g.floorBytes.Load(), int64(ram/64/2))
			require.Equal(t, []int64{g.bufferBytes.Load(), g.floorBytes.Load()}, []int64{g.process.bufferBytes.Load(), g.process.floorBytes.Load()})
		}
	}
	require.Positive(t, g.bufferBytes.Load(), "precondition")
	r.drain()
	for _, n := range []int64{g.bufferBytes.Load(), g.floorBytes.Load(), g.process.bufferBytes.Load(), g.process.floorBytes.Load(), int64(r.reservedBytes)} {
		require.Zero(t, n)
	}
}

// Go's HTTP/1 parser cuts method, target and version out of one string, the
// request line, which even "GET" keeps alive. A row holds copies, except of
// what is the process's own.
func TestARowKeepsNothingOfTheRequest(t *testing.T) {
	line := string(slices.Repeat([]byte("abcdefgh"), 4_096))
	within := func(s string) bool {
		at, from := uintptr(unsafe.Pointer(unsafe.StringData(s))), uintptr(unsafe.Pointer(unsafe.StringData(line)))
		return at >= from && at < from+uintptr(len(line))
	}
	row := requestEventRow{V2: true}
	fields, want := 0, map[string]string{}
	v := reflect.ValueOf(&row).Elem()
	for i := range v.NumField() {
		if f := v.Field(i); f.Kind() == reflect.String {
			fields++
			want[v.Type().Field(i).Name] = line[100*i : 100*i+fields]
			f.SetString(line[100*i : 100*i+fields])
		}
	}
	require.Equal(t, 14, fields)
	r := newRequestEventRecorderV2(10, 2000, nil)
	r.record(row)
	rows, _ := drained(r)
	require.Len(t, rows, 1)
	got := reflect.ValueOf(rows[0])
	for name, value := range want {
		f := got.FieldByName(name).String()
		require.Equal(t, value, f, name)
		require.Equal(t, name == "MachineID" || name == "Disposition", within(f), name)
	}
}

// Short rows fill the buffer, then wide ones come: dropping the short ones
// must give back the room they took and not only their strings.
func TestTheHeapHoldsNoMoreThanTheBufferCounts(t *testing.T) {
	const ram = 256 << 20
	g := newMemGovernor(ram, stubRSS(0), nil)
	r := newRequestEventRecorderV2(200_000, 2000, g)
	heap := func() int {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	before := heap()
	for range 200_000 {
		r.record(served("a", 200))
	}
	// 8,200 bytes of strings take 9,472, about the most Go rounds up by.
	for range 20_000 {
		row := served("", 200)
		row.UA = string(make([]byte, 8_200))
		r.record(row)
	}
	require.Greater(t, r.every, 1, "precondition")
	used := heap() - before
	require.LessOrEqual(t, used, r.reservedBytes+1<<20)
	require.LessOrEqual(t, float64(r.reservedBytes), requestShareLimit*float64(g.shareBudget)+ram/64/2)
	runtime.KeepAlive(r)
}

// Memory short for other reasons and a nearly empty buffer: there is nothing
// to free, so the buffer keeps its floor, complete, and thins past it.
func TestMemoryShortElsewhereKeepsTheFloor(t *testing.T) {
	const ram = 256 << 20
	const floor = ram / 64 / 2
	n := requestEventRowFixedBytes + heldStringBytes(&requestEventRow{Disposition: dispServed})
	full := floor / (rowChunk * n) * rowChunk // whole pieces of the buffer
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
			taken := r.gov.bufferBytes.Load()
			for range full {
				r.record(served("", 200))
			}
			require.Equal(t, 1, r.every)
			for range 10 * full {
				r.record(served("", 200))
				require.LessOrEqual(t, r.reservedBytes, floor)
			}
			require.Equal(t, taken, r.gov.bufferBytes.Load(), "the floor takes nothing of the share")
			rows, overflow := drained(r)
			require.Zero(t, overflow)
			_, weight := weightOf(rows, is("", 200))
			require.InEpsilon(t, 11*full, weight, 0.1)
		})
	}
}

// After a config reload the old app can still be full when the next one starts.
// Together their request rows stay within the process's floor and share, and
// each has room to thin its own. WAF detections have a share per app.
func TestAFullAppLeavesRoomForTheNext(t *testing.T) {
	const ram = 256 << 20
	for name, rss := range map[string]uint64{"in the share": 0, "in the floor": ram} {
		t.Run(name, func(t *testing.T) {
			var process memAccount
			share := requestShareLimit * bufferShareFraction * ram
			var apps []*requestEventRecorder
			for i := range 4 {
				g := newMemGovernor(ram, stubRSS(rss), nil)
				g.join(&process)
				r := newRequestEventRecorderV2(1<<30, 2000, g)
				apps = append(apps, r)
				for range 400_000 {
					r.record(served("a", 200))
				}
				require.Greater(t, r.every, 1, "app %d is full", i)
				require.GreaterOrEqual(t, held(r), rowChunk/2, "app %d", i)
				require.LessOrEqual(t, process.floorBytes.Load(), int64(ram/64))
				require.LessOrEqual(t, float64(process.bufferBytes.Load()), share)
			}
			if rss == 0 {
				require.Greater(t, float64(process.bufferBytes.Load()), share/3, "precondition")
				g := apps[3].gov
				require.True(t, g.tryReserve(int(int64(g.shareBudget)-g.bufferBytes.Load())))
				require.False(t, g.tryReserve(1))
				g.release(int(g.bufferBytes.Load()) - apps[3].chargedBytes)
			}
			for _, r := range apps {
				rows, overflow := drained(r)
				require.Zero(t, overflow)
				_, weight := weightOf(rows, is("a", 200))
				require.InEpsilon(t, 400_000, weight, 0.7)
			}
			require.Zero(t, process.bufferBytes.Load())
			require.Zero(t, process.floorBytes.Load())
		})
	}
}

// An app that never flushes, as its start failed, gives its room back when it
// is gone.
func TestACollectedAppGivesItsRoomBack(t *testing.T) {
	var process memAccount
	func() {
		g := newMemGovernor(256<<20, stubRSS(0), nil)
		g.join(&process)
		r := newRequestEventRecorderV2(1<<30, 2000, g)
		for range 20_000 {
			r.record(served("a", 200))
		}
		require.Positive(t, process.bufferBytes.Load())
		require.Positive(t, process.floorBytes.Load())
	}()
	require.Eventually(t, func() bool {
		runtime.GC()
		return process.bufferBytes.Load() == 0 && process.floorBytes.Load() == 0
	}, 10*time.Second, 10*time.Millisecond)
}

func TestTheAppsMemoryCountsForTheProcess(t *testing.T) {
	a, err := provisionApp(t, &IngestConfig{URL: "http://127.0.0.1:0", AuthToken: "t", RequestEvents: &RequestEventsConfig{Enabled: true, ModeV2: true}})
	require.NoError(t, err)
	require.Same(t, &processMemory, a.memGov.process)
	require.Same(t, a.memGov, a.requestEvents.gov)
}

// Request rows can be thinned, WAF detections and domain health only refused.
// They get at least the room they had when sampling by memory pressure began
// at 0.70 of the share: 90,000 requests with 1,000 bytes of strings left room
// for all of 23,000 detections.
func TestThinningLeavesRoomForOtherBuffers(t *testing.T) {
	g := newMemGovernor(256<<20, stubRSS(0), nil)
	a := &StatsApp{memGov: g, requestEvents: newRequestEventRecorderV2(200_000, 2000, g)}
	a.cfg.corazaMaxEvents = 1 << 30
	row := served("", 200)
	row.UA = string(make([]byte, 1_000))
	for range 90_000 {
		a.RecordRequestEvent(row)
		require.LessOrEqual(t, float64(g.bufferBytes.Load()), 0.7*float64(g.shareBudget))
	}
	require.Greater(t, a.requestEvents.every, 1, "precondition")
	ev := corazaDetection{RuleMsg: string(make([]byte, 1_000))}
	fit := int(0.3*float64(g.shareBudget)) / corazaDetectionBytes(&ev)
	require.Greater(t, fit, 23_000)
	for range fit {
		a.RecordCorazaDetection(ev)
	}
	require.Zero(t, a.corazaOverflow)
	require.LessOrEqual(t, g.bufferBytes.Load(), int64(g.shareBudget))

	// What they take the request rows give up.
	for range 300_000 {
		a.RecordRequestEvent(row)
		require.LessOrEqual(t, g.bufferBytes.Load(), int64(g.shareBudget))
	}
	require.LessOrEqual(t, float64(g.bufferBytes.Load()), requestShareLimit*float64(g.shareBudget))
}

// The same when the process is short of memory for other reasons. Main sampled
// from a pressure of 0.70 on and kept all 50,000 detections here.
func TestShortMemoryLeavesRoomForOtherBuffers(t *testing.T) {
	rss := uint64(0)
	g := newMemGovernor(256<<20, func() (uint64, bool) { return rss, true }, nil)
	rss = g.rssCeiling * 8 / 10
	g.refreshRSS()
	a := &StatsApp{memGov: g, requestEvents: newRequestEventRecorderV2(200_000, 2000, g)}
	a.cfg.corazaMaxEvents = 1 << 30
	row := served("", 200)
	row.UA = string(make([]byte, 1_000-requestEventRowFixedBytes))
	for range 65_000 {
		a.RecordRequestEvent(row)
	}
	var ev corazaDetection
	ev.RuleMsg = string(make([]byte, 1_000-corazaDetectionBytes(&ev)))
	for range 50_000 {
		a.RecordCorazaDetection(ev)
	}
	require.Zero(t, a.corazaOverflow)
}

// Other buffers can take the room of the request rows at once. The next
// request then makes it again alone, in one halving if that is enough, and
// the ones after it do a step or a few.
func TestOneRequestDoesOnlyTheHalvingsItNeeds(t *testing.T) {
	for _, c := range []struct {
		rows   int
		others float64 // of the share
		every  int
	}{{190_000, 0.33, 2}, {100_000, 0.65, 8}} {
		g := newMemGovernor(256<<20, stubRSS(0), nil)
		r := newRequestEventRecorderV2(200_000, 2000, g)
		for range c.rows {
			r.record(served("a", 200))
		}
		require.Equal(t, 1, r.every, "precondition")
		require.True(t, g.tryReserve(int(c.others*float64(g.shareBudget))))
		row := served("a", 200)
		row.TestRequest = true
		r.record(row)
		require.Equal(t, c.every, r.every)
		for range 1_000 {
			from, thinning := r.r, r.thinning
			r.record(row)
			if thinning && r.thinning {
				require.LessOrEqual(t, r.r-from, 4*rowChunk)
			}
		}
		require.LessOrEqual(t, r.every, 2*c.every)
	}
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
	rss = g.rssCeiling * 69 / 100
	g.refreshRSS()
	r.record(row)
	require.Equal(t, 1, r.every)
	peak = r.reservedBytes
	rss = g.rssCeiling * 71 / 100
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
		require.LessOrEqual(t, r.reservedBytes, ram/64/2)
	}
}

// The Abuse Monitor looks for each of its own test requests, also past the
// number from which other rows are sampled.
func TestTestRequestsAreNeverSampled(t *testing.T) {
	for name, c := range map[string]struct {
		r    *requestEventRecorder
		disp string
	}{
		"thinned": {newRequestEventRecorderV2(1_000, 2000, nil), dispServed},
		"blocked": {newRequestEventRecorderV2(1<<30, 100, nil), dispWafBlocked},
		"legacy":  {newRequestEventRecorder(1<<30, 100, nil), dispServed},
	} {
		t.Run(name, func(t *testing.T) {
			for i := range 50_000 {
				row := served("a", 200)
				row.Disposition, row.TestRequest = c.disp, i%1_000 == 0
				c.r.record(row)
			}
			rows, _ := drained(c.r)
			require.Less(t, len(rows), 10_000, "precondition")
			n, weight := weightOf(rows, func(x requestEventRow) bool { return x.TestRequest })
			require.Equal(t, 50, n)
			require.EqualValues(t, 50, weight)
		})
	}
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
	rows, _ := drained(r)
	_, ok := weightOf(rows, is("ok", 200))
	_, blocked := weightOf(rows, is("blocked", 403))
	require.InEpsilon(t, 60_000, ok, 0.2)
	require.InEpsilon(t, 40_000, blocked, 0.5)

	// The blocked sampler's rate is the larger one.
	r = newRequestEventRecorderV2(40_000, 2000, nil)
	for range 60_000 {
		r.record(served("ok", 200))
	}
	for range 40_000 {
		r.record(requestEventRow{V2: true, Disposition: dispWafBlocked, ClientIP: "blocked", Status: 403})
	}
	require.Equal(t, 2, r.every, "precondition")
	rows, _ = drained(r)
	_, blocked = weightOf(rows, is("blocked", 403))
	require.InEpsilon(t, 40_000, blocked, 0.12)
}

// SampleRate is 16 bits on the wire. Near the largest it can hold, rows still
// weigh what they stand for, and at the last thinning rate a row that doesn't
// fit is refused and counted.
func TestThinningStopsAtTheLargestRate(t *testing.T) {
	for _, rate := range []int{2, 1_000, 32_767, 32_768, 50_000, 65_535} {
		total := 0
		for i := range 40_000 {
			if keep, doubled := halveRow(rate, i%2 == 0); keep {
				require.LessOrEqual(t, doubled, 65_535)
				total += doubled
			}
		}
		require.InEpsilon(t, 40_000*rate, total, 0.05, "%d", rate)
	}
	r := newRequestEventRecorderV2(1, 2000, nil)
	r.every = maxEvery / 2
	for range 100 * maxEvery {
		r.record(served("a", 200))
	}
	require.Equal(t, maxEvery, r.every)
	rows, overflow := drained(r)
	require.Positive(t, overflow)
	require.Len(t, rows, 1)
	require.Equal(t, uint16(maxEvery), rows[0].SampleRate)

	// Both rates together go no further either.
	r = newRequestEventRecorderV2(1_000, 1<<30, nil)
	r.every, r.seenBlocked = maxEvery, 10<<30
	for range 3_000_000 {
		r.record(requestEventRow{V2: true, Disposition: dispWafBlocked})
	}
	rows, _ = drained(r)
	require.InDelta(t, 46, len(rows), 35)
	for _, x := range rows {
		require.Equal(t, uint16(65_535), x.SampleRate)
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
		rows, overflow := drained(r)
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
		rows := make(requestEventRows, 200_000/rowChunk)
		w, at := 0, 0
		for i := 0; i < b.N; i++ {
			if at == 0 {
				b.StopTimer()
				for i := range rows {
					rows[i] = slices.Repeat([]requestEventRow{row}, rowChunk)
				}
				w = 0
				b.StartTimer()
			}
			w, _ = thinRows(rows, w, at, at+rowChunk, 1<<30)
			at = (at + rowChunk) % (len(rows) * rowChunk)
		}
	})
}
