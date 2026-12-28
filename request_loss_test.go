package apxstats

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func pendingReports() []requestLoss {
	pendingRequestLoss.mu.Lock()
	defer pendingRequestLoss.mu.Unlock()
	return append([]requestLoss(nil), pendingRequestLoss.l...)
}

// arrivedReports reads the reports out of the bodies an ingest kept.
func arrivedReports(t *testing.T, raws [][]byte) (out []requestLoss) {
	t.Helper()
	for _, raw := range raws {
		for _, line := range bytes.Split(raw, newlineBytes) {
			if bytes.HasPrefix(line, reportRowPrefix) {
				var l requestLoss
				require.NoError(t, json.Unmarshal(line, &l))
				out = append(out, l)
			}
		}
	}
	return out
}

// lossApp is floodApp on machine m1 of cluster 42 with its ingest.
func lossApp(t *testing.T) (*StatsApp, *limitIngest) {
	t.Helper()
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.mu.Lock() // the race detector sees no order with a request of another process
	f.keep = true
	f.mu.Unlock()
	a := floodApp(t, f.srv.URL)
	a.machineID = "m1"
	return a, f
}

func servedAt(ms int64) requestEventRow {
	return requestEventRow{V2: true, TsUnixMs: ms, TsUnixSec: uint32(ms / 1000), ClientIP: "192.0.2.7", Status: 200, Disposition: dispServed}
}

func recordServed(a *StatsApp, n int) {
	for i := 0; i < n; i++ {
		a.RecordRequestEvent(servedAt(floodTsMs + int64(i)))
	}
}

// Every way the recorder leaves a row out makes one report, which says why
// and spans every request of the window, the left-out ones included.
func TestWindowThatLeftRowsOutIsReported(t *testing.T) {
	const n = 100
	share := func(part float64) *memGovernor {
		g := newMemGovernor(1<<30, stubRSS(0), nil)
		g.tryReserve(int(part * float64(g.shareBudget)))
		g.reqReserve = 0 // the reserve is used up
		return g
	}
	ceiling := newMemGovernor(1<<30, stubRSS(0), nil)
	ceiling.cachedRSS.Store(ceiling.rssCeiling + 1)
	ceiling.reqReserve = 0
	blocked := servedAt(0)
	blocked.Disposition = dispWafBlocked

	for name, c := range map[string]struct {
		r      *requestEventRecorder
		row    requestEventRow
		reason func(requestLoss) uint64
		silent bool // not one row of the window is kept
	}{
		"by number, legacy":            {newRequestEventRecorder(n, 10, nil), servedAt(0), func(l requestLoss) uint64 { return l.Sampled }, false},
		"by number, blocked":           {newRequestEventRecorderV2(n, 99, nil), blocked, func(l requestLoss) uint64 { return l.Sampled }, false},
		"by number, memory pressure":   {newRequestEventRecorderV2(n, 0, share(0.95)), servedAt(0), func(l requestLoss) uint64 { return l.Sampled }, false},
		"buffer full":                  {newRequestEventRecorderV2(n-1, 0, nil), servedAt(0), func(l requestLoss) uint64 { return l.BufferFull }, false},
		"no share left, whole window":  {newRequestEventRecorderV2(n, 0, share(1)), servedAt(0), func(l requestLoss) uint64 { return l.Memory }, true},
		"over the ceiling, all silent": {newRequestEventRecorderV2(n, 0, ceiling), servedAt(0), func(l requestLoss) uint64 { return l.Memory }, true},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := lossApp(t)
			a.requestEvents = c.r
			for i := 0; i < n; i++ {
				row := c.row
				row.TsUnixMs = floodTsMs + int64(i)
				a.RecordRequestEvent(row)
			}
			a.flushBatch(0, false)
			got := arrivedReports(t, f.raws())
			require.Len(t, got, 1)
			l, kept := got[0], 0
			for _, b := range f.bodies() {
				kept += b.types["request_event"]
			}
			require.Positive(t, c.reason(l))
			require.EqualValues(t, n, uint64(kept)+l.lost(), "every row is kept or counted")
			require.Equal(t, c.silent, kept == 0)
			require.Equal(t, []any{uint32(9730000), "m1", int64(floodTsMs), int64(floodTsMs + n - 1)}, []any{l.PS, l.MachineID, l.FirstMs, l.LastMs})
			require.Len(t, l.WindowID, 16)
			require.Equal(t, time.UnixMilli(l.LastMs).UTC().Format(time.RFC3339), l.Ts)

			recordServed(a, 1)
			a.flushBatch(0, false)
			if !c.silent {
				require.Len(t, arrivedReports(t, f.raws()), 1, "the next window lost nothing")
			}
		})
	}
}

func TestCompleteWindowSendsNoReport(t *testing.T) {
	a, f := lossApp(t)
	recordServed(a, 100)
	a.flushBatch(0, false)
	a.flushBatch(0, false)
	require.Len(t, f.raws(), 1, "an empty window still sends nothing")
	require.Empty(t, arrivedReports(t, f.raws()))
	require.Empty(t, pendingReports())
}

// A legacy row carries seconds only.
func TestReportOfLegacyRowsHasTheirTime(t *testing.T) {
	r := newRequestEventRecorder(1, 0, nil)
	r.record(requestEventRow{TsUnixSec: 100})
	r.record(requestEventRow{TsUnixSec: 90})
	_, w := r.drain()
	require.Equal(t, []int64{90_000, 100_000}, []int64{w.FirstMs, w.LastMs})
}

// However a kept window is lost on its way, the next flush of any instance
// reports it, once, and with what was sampled out of it.
func TestLostBatchIsReportedByTheNextFlush(t *testing.T) {
	const n = 50
	ship := func(status int) func(*testing.T, *StatsApp, *limitIngest) {
		return func(t *testing.T, a *StatsApp, f *limitIngest) {
			f.status = func(int, *http.Request) int { return status }
			a.flushBatch(1, false)
		}
	}
	for name, lose := range map[string]func(*testing.T, *StatsApp, *limitIngest){
		"refused":         ship(400),
		"too large":       ship(413),
		"retries used up": ship(503),
		"pushed out of the queue": func(t *testing.T, a *StatsApp, _ *limitIngest) {
			parts, _, health, _ := a.drainAndEncodeParts(false)
			dropViaQueue(t, a, newShipJob(parts, 0, health))
		},
		"encode failed": func(t *testing.T, a *StatsApp, _ *limitIngest) {
			real := encodeBatchFn
			defer func() { encodeBatchFn = real }()
			encodeBatchFn = func(batchParts, uint32, uint32, map[Key]*Counter, map[uniqueKey]map[uint64]struct{}, map[L4SniKey]*l4SniCounter, l4IpSnap, map[fingerprintKey]*fingerprintCounter, map[fingerprintIpKey]*fingerprintCounter, []corazaDetection, map[challengeAttemptKey]uint64, map[edgeVerifyAttemptKey]uint64, []requestEventRow, ...map[l4BlockKey]uint64) ([]batchPart, error) {
				return nil, errors.New("encode")
			}
			a.flushBatch(0, false)
		},
		"final flush at a reload": func(t *testing.T, a *StatsApp, f *limitIngest) {
			f.status = func(int, *http.Request) int { return 400 }
			require.NoError(t, a.Start())
			require.NoError(t, a.Stop())
			<-a.shipDone
			// The retired delivery picks the report up too and hands it on.
			awaitHTTPRetirementIdle(t, a)
		},
		"retired, no slot free": func(t *testing.T, a *StatsApp, _ *limitIngest) {
			for acquireRetiredSlot() {
				defer releaseRetiredSlot()
			}
			a.httpDeliveryPending, a.httpDeliveryDone = true, make(chan struct{})
			a.deliverRetiredHTTP()
		},
		"instance that never started": func(t *testing.T, a *StatsApp, _ *limitIngest) {
			require.NoError(t, a.Cleanup())
		},
	} {
		t.Run(name, func(t *testing.T) {
			old, f := lossApp(t)
			old.requestEvents.maxRows = n
			recordServed(old, n+7)
			live := newTestApp(t, f.srv.URL, "key", func(a *StatsApp) { a.ProxyServerIDValue = 9730000 })
			lose(t, old, f)
			require.Empty(t, f.raws())

			// The first flush that carries the report is lost too.
			f.status = func(int, *http.Request) int { return 400 }
			live.flushBatch(0, false)
			require.Empty(t, f.raws())

			f.status = nil
			live.flushBatch(0, false)
			live.flushBatch(0, false)
			got := arrivedReports(t, f.raws())
			require.Len(t, got, 1)
			l := got[0]
			require.Equal(t, []uint64{0, 7, 0, n}, []uint64{l.Sampled, l.BufferFull, l.Memory, l.Undelivered})
			require.Equal(t, []any{"m1", int64(floodTsMs), int64(floodTsMs + n + 6)}, []any{l.MachineID, l.FirstMs, l.LastMs})
			require.Empty(t, pendingReports())
		})
	}
}

// An app that never started reports what it was handed also when no row was
// kept, and what requests hand it after its Cleanup.
func TestNeverStartedAppReportsItsWholeWindow(t *testing.T) {
	lost := func() (n uint64) {
		for _, l := range takeRequestLoss(9730000) {
			n += l.lost()
		}
		return n
	}
	for name, gov := range map[string]*memGovernor{"kept": nil, "none kept": newMemGovernor(1<<30, stubRSS(0), nil)} {
		t.Run(name, func(t *testing.T) {
			a, _ := lossApp(t)
			if gov != nil {
				gov.cachedRSS.Store(gov.rssCeiling + 1)
				gov.reqReserve = 0 // the reserve is used up
			}
			a.requestEvents = newRequestEventRecorderV2(100, 0, gov)
			recordServed(a, 50)
			require.Len(t, a.requestEvents.rows, map[bool]int{true: 50}[gov == nil])
			require.NoError(t, a.Cleanup())
			require.EqualValues(t, 50, lost())

			recordServed(a, 5)
			a.finishHTTPRecord()
			require.EqualValues(t, 5, lost())
			a.finishHTTPRecord()
			require.Empty(t, pendingReports())
		})
	}
}

// A report that was merged with an older window and one that wasn't share an
// id. Whichever comes back second, the merged one keeps the older hour.
func TestReturnedReportNeverNarrowsAKnownOne(t *testing.T) {
	a, f := lossApp(t)
	older := requestLoss{PS: 9730000, WindowID: "older", FirstMs: floodTsMs, LastMs: floodTsMs + 1, Sampled: 2, BufferFull: 3, Memory: 5}
	window := requestLoss{PS: 9730000, WindowID: "window", FirstMs: floodTsMs + hourMs, LastMs: floodTsMs + hourMs + 1, Memory: 1}
	loseRequestRows([]requestLoss{older, window}, requestLoss{}, 0) // a part comes back
	for i := 0; i < requestLossMaxPending-1; i++ {                  // more failures: the older is merged into window
		addRequestLoss(requestLoss{PS: 9730000, WindowID: newRequestWindowID(), FirstMs: window.FirstMs, LastMs: window.LastMs, Sampled: 1})
	}
	parts, _, health, ok := a.drainAndEncodeParts(false) // another flush takes the merged one
	require.True(t, ok)
	loseRequestRows(nil, window, 4)                             // a last part of the window as it was
	newShipJob(parts, 0, health).lose(domainHealthDropDelivery) // and that flush fails
	loseRequestRows([]requestLoss{window}, requestLoss{}, 0)    // the other order
	a.flushBatch(0, false)

	var got []requestLoss
	for _, l := range arrivedReports(t, f.raws()) {
		if l.WindowID == "window" {
			l.Type, l.Ts, l.MachineID = "", "", ""
			got = append(got, l)
		}
	}
	require.Equal(t, []requestLoss{{PS: 9730000, WindowID: "window", FirstMs: older.FirstMs, LastMs: window.LastMs, Sampled: 2, BufferFull: 3, Memory: 6, Undelivered: 4}}, got)
}

// Halved after a 413, each half answers for its own rows of the window.
func TestHalvesReportTheirOwnRows(t *testing.T) {
	smallParts(t, 1<<20)
	a, _ := lossApp(t)
	a.requestEvents.maxRows = 100
	addRequestLoss(requestLoss{PS: 9730000, WindowID: "earlier", Sampled: 3})
	recordServed(a, 120)
	parts, _, _, _ := a.drainAndEncodeParts(false)
	require.Len(t, parts, 1)
	p := parts[0]
	require.Len(t, p.reports, 2)
	require.Equal(t, 100, p.events)
	halves, err := halve(p, 1)
	require.NoError(t, err)
	require.Equal(t, []int{0, p.events}, []int{halves[0].events, halves[1].events})
	for i := range halves {
		require.Len(t, halves[i].reports, 1)
		require.Equal(t, p.window, halves[i].window)
		halves[i].fail()
	}
	got := pendingReports()
	require.Len(t, got, 2)
	require.EqualValues(t, []uint64{3, 0}, []uint64{got[0].Sampled, got[0].Undelivered})
	require.EqualValues(t, []uint64{20, uint64(p.events)}, []uint64{got[1].BufferFull, got[1].Undelivered})
}

// A report stays with its cluster: the app refuses a batch of two.
func TestReportWaitsForItsOwnCluster(t *testing.T) {
	a, f := lossApp(t)
	addRequestLoss(requestLoss{PS: 7, WindowID: "other", Sampled: 1})
	a.flushBatch(0, false)
	require.Empty(t, f.raws())
	require.Len(t, pendingReports(), 1)
}

// At the bound two reports become one over both windows, and none is lost.
func TestPendingReportsAreMergedAtTheBound(t *testing.T) {
	resetChallengeLoss(t)
	addRequestLoss(requestLoss{PS: 7, WindowID: "other", FirstMs: 1, LastMs: 2, Sampled: 1})
	const n = requestLossMaxPending + 100
	for i := int64(1); i <= n; i++ {
		addRequestLoss(requestLoss{PS: 42, WindowID: newRequestWindowID(), FirstMs: i * 30_000, LastMs: i*30_000 + 29_999, Sampled: 1, BufferFull: 2, Memory: 3, Undelivered: 4})
	}
	require.LessOrEqual(t, len(pendingReports()), requestLossMaxPending)
	got := takeRequestLoss(42)
	var sum requestLoss
	covered := map[int64]bool{}
	for _, l := range got {
		sum.add(l)
		for ms := l.FirstMs; ms <= l.LastMs; ms += 30_000 {
			covered[ms/30_000] = true
		}
	}
	require.Equal(t, requestLoss{Sampled: n, BufferFull: 2 * n, Memory: 3 * n, Undelivered: 4 * n}, sum)
	require.Len(t, covered, n)
	require.Len(t, pendingReports(), 1, "the other cluster's report is untouched")
}

// Random floods over an hour boundary on two instances, through random
// refusals, 413s, evictions and small parts: once the ingest answers again,
// every row that did not arrive is in an hour some report touches, and the
// lost rows are counted exactly. Without a loss there is no report.
func TestEveryMissingRowIsInAReportedHour(t *testing.T) {
	lossy, clean := 0, 0
	for seed := int64(1); seed <= 25; seed++ {
		rng := rand.New(rand.NewSource(seed))
		smallParts(t, 8<<10+rng.Intn(64<<10))
		a, f := lossApp(t)
		f.maxBody = 2<<10 + rng.Intn(64<<10)
		b := newTestApp(t, f.srv.URL, "key", func(a *StatsApp) { a.ProxyServerIDValue = 9730000 })
		b.machineID, b.requestEvents = "m2", newRequestEventRecorderV2(200_000, 2000, nil)
		apps := []*StatsApp{a, b}
		faults := rng.Intn(4) > 0
		if faults {
			a.requestEvents.maxRows, b.requestEvents.blockedThreshold = 200+rng.Intn(2000), 50+rng.Intn(500)
			f.status = func(int, *http.Request) int {
				return []int{0, 0, 0, 400, 503}[rng.Intn(5)]
			}
		} else {
			f.maxBody = appMaxBody
		}

		start := (floodTsMs/hourMs+1)*hourMs - 60_000
		sent := map[string]int64{}
		for w := int64(0); w < 5; w++ {
			for _, a := range apps {
				for i, n := 0, rng.Intn(1500); i < n; i++ {
					row := floodRow(i+1, n+1, rng, "ua")
					row.TsUnixMs = start + w*30_000 + int64(rng.Intn(30_000))
					row.ClientIP = "192.0.2." + string(rune('1'+rng.Intn(9)))
					if rng.Intn(3) == 0 {
						row.Disposition = dispWafBlocked
					}
					sent[row.RequestID] = row.TsUnixMs
					a.RecordRequestEvent(row)
				}
				if faults && rng.Intn(5) == 0 {
					if parts, _, health, ok := a.drainAndEncodeParts(false); ok {
						dropViaQueue(t, a, newShipJob(parts, 0, health))
					}
				}
				a.flushBatch(rng.Intn(2), false)
			}
		}
		f.status, f.maxBody = nil, appMaxBody
		a.flushBatch(0, false)

		for _, ids := range readArrived(t, f.raws()).events {
			for id := range ids {
				delete(sent, id)
			}
		}
		reports, hours, lost := arrivedReports(t, f.raws()), map[int64]bool{}, map[string]requestLoss{}
		for _, l := range reports {
			for h := l.FirstMs / hourMs; h <= l.LastMs/hourMs; h++ {
				hours[h] = true
			}
			if l.lost() > lost[l.WindowID].lost() {
				lost[l.WindowID] = l
			}
		}
		for id, ms := range sent {
			require.True(t, hours[ms/hourMs], "seed %d: lost row %s is in no report", seed, id)
		}
		var counted uint64
		for _, l := range lost {
			counted += l.lost()
		}
		require.EqualValues(t, len(sent), counted, "seed %d", seed)
		require.Empty(t, pendingReports())
		if len(sent) == 0 {
			clean++
			require.Empty(t, reports, "seed %d", seed)
		} else {
			lossy++
		}
	}
	t.Logf("%d floods lost rows, %d lost none", lossy, clean)
	require.Greater(t, lossy, 10)
	require.Greater(t, clean, 2)
}

// Two compares and a counter per request: a report costs a request's path
// nothing that shows beside building and copying its row.
func BenchmarkRequestEventRecord(b *testing.B) {
	r := newRequestEventRecorderV2(1<<30, 2000, newMemGovernor(1<<40, stubRSS(0), nil))
	row := servedAt(floodTsMs)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if i%200_000 == 0 {
			r.drain()
		}
		r.record(row)
	}
}
