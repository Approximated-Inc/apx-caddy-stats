package apxstats

import (
	"context"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

// ledgerApps are the old and the new app of one process, by a clock at ms.
func ledgerApps(t *testing.T, ms int64) (a, b *StatsApp, f *limitIngest, now interface {
	Store(int64)
	Load() int64
	Add(int64) int64
}) {
	t.Helper()
	a, f = lossApp(t)
	clock := testLedger(t)
	clock.Store(ms)
	withTotals(a)
	b = newTestApp(t, f.srv.URL, "key", func(b *StatsApp) { b.ProxyServerIDValue = a.ProxyServerIDValue })
	b.machineID, b.requestEvents = "m1", newRequestEventRecorderV2(200_000, 2000, nil)
	withTotals(b)
	return a, b, f, clock
}

type windowNumbers struct {
	seq, prev                uint64
	since, from, at, through int64
}

func numbersOf(ws []windowRow) (out []windowNumbers) {
	for _, w := range ws {
		out = append(out, windowNumbers{w.Seq, w.Prev, w.SinceMs, w.FromMs, w.AtMs, w.ThroughMs})
	}
	return out
}

// Every flush sends its window's row, an idle one too. Two apps share the
// numbers, and as long as one holds a request the other's flush covers the
// time before that request only.
func TestEveryWindowReportsItself(t *testing.T) {
	const t0 = floodTsMs
	a, b, f, now := ledgerApps(t, t0)
	flush := func(app *StatsApp, at int64) { now.Store(t0 + at); app.flushBatch(0, false) }
	flush(a, 10)
	a.RecordRequestEvent(servedAt(t0 + 20))
	b.RecordRequestEvent(servedAt(t0 + 25))
	flush(b, 30)
	flush(b, 40)
	flush(a, 50)
	b.flushBatch(0, true) // a retired app without a request: no window
	flush(b, 60)
	require.Equal(t, []windowNumbers{
		{1, 0, t0, t0, t0 + 10, t0 + 10},
		{2, 0, t0, t0 + 10, t0 + 30, t0 + 20},
		{3, 2, t0, t0 + 30, t0 + 40, t0 + 20},
		{4, 2, t0, t0 + 40, t0 + 50, t0 + 50},
		{5, 4, t0, t0 + 50, t0 + 60, t0 + 60},
	}, numbersOf(arrivedWindows(t, f.raws())))
	w := arrivedWindows(t, f.raws())[1]
	require.Equal(t, []any{"m1", uint32(9730000), []int64{t0 / hourMs}, []uint64{1}, []uint64{0}, int64(t0 + 25), int64(t0 + 25), uint64(0), ""},
		[]any{w.MachineID, w.PS, w.Hours, w.Rows, w.Records, w.FirstMs, w.LastMs, w.Lost, w.ToolVersion})
	require.Regexp(t, `^[0-9a-f]{8}$`, w.Process)
	require.Equal(t, "2026-", w.Ts[:5])
	require.Equal(t, w.name(), wireRows(t, f.raws())[0].WindowID)
}

// A flush can overtake a request between its stamp and the buffer, and a
// machine can be suspended there. The request then counts at the flush's time.
func TestAnOvertakenRequestMovesPastTheFlush(t *testing.T) {
	const t0 = floodTsMs
	a, _, f, now := ledgerApps(t, t0)
	now.Store(t0 + 5_000)
	a.flushBatch(0, false)
	a.RecordRequestEvent(servedAt(t0 + 4_999))
	a.RecordRequestEvent(servedAt(t0 + 7_000))
	a.RecordRequestEvent(servedAt(t0 + 4_000))
	now.Store(t0 + 3*hourMs) // slept
	a.flushBatch(0, false)
	var got []int64
	for _, r := range wireRows(t, f.raws()) {
		got = append(got, r.TsMs-t0)
	}
	require.Equal(t, []int64{5_000, 7_000, 5_000}, got)
	w := arrivedWindows(t, f.raws())[1]
	require.Equal(t, []int64{t0 + 5_000, t0 + 3*hourMs}, []int64{w.FromMs, w.ThroughMs})
	require.Equal(t, []int64{t0 / hourMs}, w.Hours, "requests from before the sleep keep their hour")
}

// A window that the app never hears of leaves a gap, if it held a request:
// one given up, one of an app without the setting, one of the old recorder.
func TestAWindowUnsaidLeavesAGap(t *testing.T) {
	const t0 = floodTsMs
	a, b, f, _ := ledgerApps(t, t0)
	b.requestEvents.tool = nil
	a.flushBatch(0, false)
	b.flushBatch(0, false)
	b.reportUnshippedEvents()
	a.flushBatch(0, false)
	b.RecordRequestEvent(servedAt(t0))
	b.flushBatch(0, false)
	a.flushBatch(0, false)
	a.RecordRequestEvent(servedAt(t0))
	a.reportUnshippedEvents()
	b.requestEvents = newRequestEventRecorder(10, 0, nil)
	a.flushBatch(0, false)
	b.RecordRequestEvent(requestEventRow{TsUnixSec: t0 / 1000})
	b.flushBatch(0, false)
	a.flushBatch(0, false)
	var got [][2]uint64
	for _, w := range arrivedWindows(t, f.raws()) {
		got = append(got, [2]uint64{w.Seq, w.Prev})
	}
	require.Equal(t, [][2]uint64{{1, 0}, {2, 0}, {4, 3}, {6, 5}, {8, 7}}, got)
	for _, r := range wireRows(t, f.raws())[:1] {
		require.Empty(t, r.WindowID)
	}
}

// A clock set back by more than a moment starts the ledger over. Until it was
// past the mark again every request would move to the mark.
func TestAClockSetBackStartsOver(t *testing.T) {
	const t0 = floodTsMs
	a, _, f, now := ledgerApps(t, t0)
	for _, ms := range []int64{t0 + 10_000, t0 + 6_000, t0 - hourMs} {
		now.Store(ms)
		a.RecordRequestEvent(servedAt(ms))
		a.flushBatch(0, false)
	}
	ws := arrivedWindows(t, f.raws())
	require.Equal(t, windowNumbers{2, 1, t0, t0 + 10_000, t0 + 10_000, t0 + 10_000}, numbersOf(ws)[1])
	require.Equal(t, windowNumbers{1, 0, t0 - hourMs, t0 - hourMs, t0 - hourMs, t0 - hourMs}, numbersOf(ws)[2])
	require.NotEqual(t, ws[1].Process, ws[2].Process)
}

// Once every app has stopped, the process sends what the last requests left
// and that nothing follows, unless an app still holds a request. A request
// that is still open is named: it may end after all.
func TestTheProcessSaysGoodbye(t *testing.T) {
	const t0 = floodTsMs
	last := func(t *testing.T, f *limitIngest) windowRow {
		ws := arrivedWindows(t, f.raws())
		return ws[len(ws)-1]
	}
	t.Run("nothing left", func(t *testing.T) {
		a, _, f, _ := ledgerApps(t, t0)
		require.True(t, ledger.live(a), "no window yet")
		a.flushBatch(0, false)
		require.False(t, ledger.live(a))
		a.RecordRequestEvent(servedAt(t0))
		ledger.goodbye(context.Background())
		require.Equal(t, []any{true, int64(0), []uint64{1}}, []any{last(t, f).Final, last(t, f).Open, last(t, f).Rows})
	})
	t.Run("another app holds a request", func(t *testing.T) {
		a, b, f, _ := ledgerApps(t, t0)
		ledger.live(a)
		b.RecordRequestEvent(servedAt(t0))
		ledger.goodbye(context.Background())
		require.False(t, last(t, f).Final)
	})
	t.Run("late requests are on their way", func(t *testing.T) {
		a, b, f, _ := ledgerApps(t, t0)
		ledger.live(a)
		b.RecordRequestEvent(servedAt(t0))
		a.httpDeliveryRunning, a.httpDeliveryDone = true, make(chan struct{})
		time.AfterFunc(20*time.Millisecond, func() {
			b.flushBatch(0, true)
			close(a.httpDeliveryDone)
		})
		ledger.goodbye(context.Background())
		require.Equal(t, []any{true, uint64(1)}, []any{last(t, f).Final, last(t, f).Prev})
	})
	t.Run("a request is open", func(t *testing.T) {
		a, _, f, _ := ledgerApps(t, t0)
		ledger.live(a)
		a.reqEventsModeV2 = true
		h := &StatsHandler{app: a}
		require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), newRequestWithReplacer("GET", "/", "7", nil), caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			ledger.goodbye(context.Background())
			return nil
		})))
		require.Equal(t, []any{true, int64(1)}, []any{last(t, f).Final, last(t, f).Open})
		require.Zero(t, ledger.open.Load())
	})
	t.Run("the setting is off", func(t *testing.T) {
		_, _, f, _ := ledgerApps(t, t0)
		ledger.goodbye(context.Background())
		require.Empty(t, f.raws())
	})
}

// The first app of a process that counts reports it at its start, not half a
// minute later. The next one has nothing new to say.
func TestStartReportsTheProcess(t *testing.T) {
	a, b, f, _ := ledgerApps(t, floodTsMs)
	for _, app := range []*StatsApp{a, b} {
		app.stopCh = make(chan struct{})
		app.cfg.flushInterval = time.Hour
		require.NoError(t, app.Start())
	}
	require.Eventually(t, func() bool { return len(f.raws()) == 1 }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 1, arrivedWindows(t, f.raws())[0].Seq)
	require.NoError(t, a.Stop())
	require.NoError(t, b.Stop())
	for _, app := range []*StatsApp{a, b} { // their last deliveries end on their own
		app.httpDeliveryMu.Lock()
		done := app.httpDeliveryDone
		app.httpDeliveryMu.Unlock()
		if done != nil {
			<-done
		}
	}
	require.Len(t, arrivedWindows(t, f.raws()), 3)
	require.Same(t, b, ledger.app)
}

// Requests stamped and recorded while two apps flush: the ledger's rule holds
// (judged checks it), and every request is in the window that names it.
func TestTheRuleHoldsUnderConcurrentFlushes(t *testing.T) {
	a, b, f, _ := ledgerApps(t, 1)
	ledgerNow = func() int64 { return time.Now().UnixMicro() } // finer, to meet more races
	ledger = &windowLedger{}
	ledger.start()
	apps := []*StatsApp{a, b}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 3000 {
				row := servedAt(ledgerNow())
				row.RequestID = string(rune('a'+g)) + time.Duration(i).String()
				if i%7 == 0 {
					runtime.Gosched()
				}
				apps[g%2].RecordRequestEvent(row)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		apps[rand.Intn(2)].flushBatch(0, false)
	}
	a.flushBatch(0, false)
	b.flushBatch(0, false)
	_, lost, _ := judged(t, f.raws())
	require.Empty(t, lost)
	require.Len(t, wireRows(t, f.raws()), 24_000)
}

// The goodbye is the last thing a real process does. The child is this test
// again: it runs the app under Caddy and gets the signal that Fly sends.
func TestAStoppedProcessSaysGoodbye(t *testing.T) {
	if cfg := os.Getenv("APX_LEDGER_CHILD"); cfg != "" {
		caddy.TrapSignals()
		require.NoError(t, caddy.Load([]byte(cfg), true))
		require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
		time.Sleep(10 * time.Second)
		return
	}
	_, f := lossApp(t)
	cfg := `{"admin":{"disabled":true},"apps":{"apx_stats":{"proxy_server_id":7,"machine_id":"m1","ingest":{"url":"` + f.srv.URL + `","auth_token":"k",
		"request_events":{"enabled":true,"mode_v2":true,"visitor_totals":{"tool_version":"v1","tool_words":["curl"]}}}}}}`
	child := exec.Command(os.Args[0], "-test.run", "^TestAStoppedProcessSaysGoodbye$")
	child.Env = append(os.Environ(), "APX_LEDGER_CHILD="+cfg)
	out, err := child.CombinedOutput()
	require.NoError(t, err, string(out))
	ws := arrivedWindows(t, f.raws())
	require.NotEmpty(t, ws, string(out))
	require.Equal(t, []any{true, int64(0), "m1", uint32(7)}, []any{ws[len(ws)-1].Final, ws[len(ws)-1].Open, ws[len(ws)-1].MachineID, ws[len(ws)-1].PS})
}
