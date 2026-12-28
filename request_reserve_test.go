package apxstats

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// noMemory is a 256 MB machine at one of the governor's limits, its reserve free.
func noMemory(t *testing.T, limit string) *memGovernor {
	t.Helper()
	require.Zero(t, requestReserveHeld.Load(), "an earlier test still holds some of the reserve")
	g := newMemGovernor(256<<20, stubRSS(100<<20), nil)
	switch limit {
	case "over the ceiling":
		g.cachedRSS.Store(g.rssCeiling + 1)
	case "near the ceiling":
		g.cachedRSS.Store(g.baselineRSS + (g.rssCeiling-g.baselineRSS)*9/10)
	case "share full":
		g.tryReserve(int(g.shareBudget))
	case "share nearly full":
		g.tryReserve(int(g.shareBudget * 9 / 10))
	}
	return g
}

func reserveApp(t *testing.T, limit string) (*StatsApp, *limitIngest) {
	t.Helper()
	a, f := lossApp(t)
	a.cfg.corazaMaxEvents = 1000
	a.memGov = noMemory(t, limit)
	a.requestEvents.gov = a.memGov
	return a, f
}

// sentRates counts the request events that arrived by their sample rate.
func sentRates(t *testing.T, f *limitIngest) map[uint16]int {
	t.Helper()
	rates := map[uint16]int{}
	for _, raw := range f.raws() {
		for _, line := range bytes.Split(raw, newlineBytes) {
			var row struct {
				Type string `json:"_type"`
				Rate uint16 `json:"sample_rate"`
			}
			if len(line) > 0 && json.Unmarshal(line, &row) == nil && row.Type == "request_event" {
				rates[row.Rate]++
			}
		}
	}
	return rates
}

// The rows of ordinary traffic while the memory is used up by something else
// all arrive, at the rate they were kept at, and no loss is reported.
func TestRequestRowsSurviveAFullMemory(t *testing.T) {
	const n = 5000 // 170 a second
	for _, limit := range []string{"over the ceiling", "near the ceiling", "share full", "share nearly full"} {
		t.Run(limit, func(t *testing.T) {
			a, f := reserveApp(t, limit)
			before := a.memGov.bufferBytes.Load()
			recordServed(a, n-1)
			blocked := servedAt(floodTsMs)
			blocked.Disposition = dispWafBlocked
			a.RecordRequestEvent(blocked)
			require.Equal(t, before, a.memGov.bufferBytes.Load(), "the detections' share is as before")
			a.RecordCorazaDetection(corazaDetection{RuleID: 942100})
			if a.memGov.tryReserve(1000) {
				require.Zero(t, a.corazaOverflow)
			} else {
				require.EqualValues(t, 1, a.corazaOverflow, "a detection has no reserve")
			}
			a.flushBatch(0, false)
			require.Equal(t, map[uint16]int{1: n}, sentRates(t, f))
			require.Empty(t, arrivedReports(t, f.raws()))
		})
	}
}

// Past the reserve a flood is lost as before, and says so.
func TestFloodPastTheReserveIsReported(t *testing.T) {
	const n = 40_000
	for limit, reason := range map[string]func(requestLoss) uint64{
		"over the ceiling":  func(l requestLoss) uint64 { return l.Sampled + l.Memory },
		"near the ceiling":  func(l requestLoss) uint64 { return l.Sampled },
		"share nearly full": func(l requestLoss) uint64 { return l.Sampled },
	} {
		t.Run(limit, func(t *testing.T) {
			a, f := reserveApp(t, limit)
			recordServed(a, n)
			a.flushBatch(0, false)
			got := arrivedReports(t, f.raws())
			require.Len(t, got, 1)
			require.Greater(t, reason(got[0]), uint64(n/2))
			kept := 0
			for _, k := range sentRates(t, f) {
				kept += k
			}
			require.EqualValues(t, n, uint64(kept)+got[0].lost())
			require.Greater(t, sentRates(t, f)[1], 10_000)
		})
	}
}

// Blocked requests are sampled by number as without a governor.
func TestReserveLeavesTheSamplingOfBlockedRequests(t *testing.T) {
	run := func(g *memGovernor) (rates []uint16, l requestLoss) {
		r := newRequestEventRecorderV2(200_000, 2000, g)
		row := servedAt(floodTsMs)
		row.Disposition = dispWafBlocked
		for i := 0; i < 40_000; i++ {
			r.record(row)
		}
		rows, w := r.drain()
		for _, row := range rows {
			rates = append(rates, row.SampleRate)
		}
		releaseRequestReserve(w)
		w.reserve = 0
		return rates, w
	}
	rates, l := run(nil)
	require.Positive(t, l.Sampled)
	gotRates, got := run(noMemory(t, "over the ceiling"))
	require.Equal(t, rates, gotRates)
	require.Equal(t, l, got)
}

// With many writers, and with windows still being encoded, the rows held
// never take more than the reserve.
func TestReserveIsNeverExceeded(t *testing.T) {
	const writers, each = 16, 4000
	g := noMemory(t, "over the ceiling")
	r := newRequestEventRecorderV2(200_000, 2000, g)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				r.record(servedAt(floodTsMs + int64(j)))
			}
		}()
	}
	go func() { wg.Wait(); close(done) }()

	kept, most := 0, 0
	lost := uint64(0)
	held := func(rows []requestEventRow) (n int) {
		for i := range rows {
			n += requestEventRowBytes(&rows[i])
		}
		return n
	}
	var before requestLoss // drained, not yet encoded
	drain := func() {
		rows, w := r.drain()
		require.Equal(t, held(rows), w.reserve)
		most = max(most, before.reserve+w.reserve)
		kept, lost = kept+len(rows), lost+w.lost()
		releaseRequestReserve(before)
		before = w
	}
	for finished := false; !finished; {
		select {
		case <-done:
			finished = true
		default:
		}
		drain()
	}
	drain()
	releaseRequestReserve(before)
	require.LessOrEqual(t, most, g.reqReserve)
	require.EqualValues(t, writers*each, uint64(kept)+lost)
	require.Zero(t, requestReserveHeld.Load())

	// Without a drain between them.
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				r.record(servedAt(floodTsMs))
			}
		}()
	}
	wg.Wait()
	rows, w := r.drain()
	row := servedAt(floodTsMs)
	require.Len(t, rows, g.reqReserve/requestEventRowBytes(&row))
	require.Equal(t, held(rows), w.reserve)
	require.Positive(t, w.Memory)
	releaseRequestReserve(w)
}

// One reserve for the process: the old and the new app of a reload, each with
// its governor, share it, and what one frees the other may take.
func TestTwoRecordersShareTheReserve(t *testing.T) {
	const n = 30_000
	row := servedAt(floodTsMs)
	var rs [2]*requestEventRecorder
	for i := range rs {
		rs[i] = newRequestEventRecorderV2(200_000, 2000, noMemory(t, "over the ceiling"))
	}
	reserve := rs[0].gov.reqReserve
	room := reserve / requestEventRowBytes(&row)
	fill := func(rs ...*requestEventRecorder) {
		var wg sync.WaitGroup
		for _, r := range rs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < n; i++ {
					r.record(row)
				}
			}()
		}
		wg.Wait()
	}
	fill(rs[:]...)
	oldRows, old := rs[0].drain()
	newRows, live := rs[1].drain()
	require.LessOrEqual(t, old.reserve+live.reserve, reserve)
	require.Len(t, append(oldRows, newRows...), room)
	require.EqualValues(t, 2*n-room, old.lost()+live.lost())

	releaseRequestReserve(old)
	fill(rs[1])
	rows, again := rs[1].drain()
	require.Len(t, rows, len(oldRows))
	releaseRequestReserve(live)
	releaseRequestReserve(again)
	require.Zero(t, requestReserveHeld.Load())
}

// The reserve is taken until the flush has encoded or given up the rows, then
// the next window has all of it.
func TestReserveIsFreeAfterSending(t *testing.T) {
	encode := encodeBatchFn
	t.Cleanup(func() { encodeBatchFn = encode })
	a, f := reserveApp(t, "over the ceiling")
	fill := func() int { // rows kept of a flood
		recordServed(a, 20_000)
		a.requestEvents.mu.Lock()
		defer a.requestEvents.mu.Unlock()
		return len(a.requestEvents.rows)
	}
	full := fill()
	require.Greater(t, full, 10_000)
	require.Less(t, full, 20_000)
	a.flushBatch(0, false)
	require.Equal(t, full, sentRates(t, f)[1])
	require.Equal(t, full, fill(), "sent")
	a.reportUnshippedEvents()
	require.Equal(t, full, fill(), "given up")

	during := -1
	encodeBatchFn = func(batchParts, uint32, uint32, map[Key]*Counter, map[uniqueKey]map[uint64]struct{}, map[L4SniKey]*l4SniCounter, l4IpSnap, map[fingerprintKey]*fingerprintCounter, map[fingerprintIpKey]*fingerprintCounter, []corazaDetection, map[challengeAttemptKey]uint64, map[edgeVerifyAttemptKey]uint64, []requestEventRow, ...map[l4BlockKey]uint64) ([]batchPart, error) {
		during = fill()
		return nil, errors.New("encode failed")
	}
	a.flushBatch(0, false)
	require.Zero(t, during, "still held while they are encoded")
	a.reportUnshippedEvents()
	require.Equal(t, full, fill(), "encoding failed")
	a.reportUnshippedEvents()
}
