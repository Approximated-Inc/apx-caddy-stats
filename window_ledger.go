package apxstats

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// windowLedger numbers the flush windows of request events of the whole
// process, whichever app they are of, while visitors are counted. Each window
// then sends a `request_window` row with its number and how much it sent, and
// each of its request rows names it. So the app can tell that nothing is still
// on its way, also from a window or a machine that it never hears of again.
//
// It rests on one rule: no window holds a request from before the through_ms
// of a window with a lower number. A request is stamped before it is recorded,
// so stamp moves one that a flush has overtaken to the time of that flush.
type windowLedger struct {
	started atomic.Bool  // an app of this process counts, or did
	open    atomic.Int64 // requests in the handler

	mu      sync.Mutex
	process string
	sinceMs int64  // what came before is in no window of the ledger
	seq     uint64 // last number given
	held    uint64 // last number given to a window with requests
	markMs  int64  // time of the last flush of any app
	// pending is the first request time of each buffer that holds any.
	pending map[*requestEventRecorder]int64
	app     *StatsApp // the live one, if it counts: it says goodbye
}

var (
	ledger       = &windowLedger{}
	ledgerNow    = func() int64 { return time.Now().UnixMilli() }
	ledgerOnExit sync.Once
)

// ledgerClockBackMs is how far the clock may be set back before the ledger
// starts over: until the clock is past the mark again, stamp moves requests.
const ledgerClockBackMs = 5_000

// windowRow is the `request_window` NDJSON row.
type windowRow struct {
	Type      string `json:"_type"`
	Ts        string `json:"ts"` // AtMs, as every row carries a ts
	PS        uint32 `json:"proxy_server_id"`
	MachineID string `json:"machine_id"`
	Process   string `json:"process"`
	Seq       uint64 `json:"seq"`
	// Prev is the last window before this one that held requests. Those
	// between are empty, so it is no loss if they never arrive.
	Prev    uint64 `json:"prev"`
	SinceMs int64  `json:"since_ms"`
	FromMs  int64  `json:"from_ms"` // the flush before
	AtMs    int64  `json:"at_ms"`   // this flush
	// ThroughMs: every request before it is in this window or an earlier one.
	// It is AtMs unless another app of the process still holds requests.
	ThroughMs int64  `json:"through_ms"`
	FirstMs   int64  `json:"first_ts_ms"` // of its requests, kept or not
	LastMs    int64  `json:"last_ts_ms"`
	Lost      uint64 `json:"lost"` // requests without a row
	// Per clock hour (Unix hours): the request rows and the visitor_total
	// records it sends. A window that lost requests and names no tool list has
	// no records that can stand for them.
	Hours       []int64  `json:"hours"`
	Rows        []uint64 `json:"rows"`
	Records     []uint64 `json:"records"`
	ToolVersion string   `json:"tool_version"`
	// Final: the process is about to end and no app holds a request. Open ones
	// may still end in the moment that is left.
	Final bool  `json:"final"`
	Open  int64 `json:"open"`
}

func (w *windowRow) name() string { return fmt.Sprintf("%s-%d", w.Process, w.Seq) }

// start begins the ledger with the first app of the process that counts.
func (l *windowLedger) start() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.started.Load() {
		return
	}
	l.pending = map[*requestEventRecorder]int64{}
	l.restartLocked(ledgerNow())
	l.started.Store(true)
	ledgerOnExit.Do(func() { caddy.OnExit(func(ctx context.Context) { ledger.goodbye(ctx) }) })
}

func (l *windowLedger) restartLocked(now int64) {
	l.process = fmt.Sprintf("%08x", rand.Uint32())
	l.sinceMs, l.markMs, l.seq, l.held = now, now, 0, 0
}

// live names the app that serves from now on, nil for one that doesn't count.
// It reports whether the process has sent no window yet.
func (l *windowLedger) live(a *StatsApp) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.app = a
	return a != nil && l.seq == 0
}

// stamp keeps the rule for a row about to go into r. Caller holds r.mu.
func (l *windowLedger) stamp(r *requestEventRecorder, row *requestEventRow) {
	if !l.started.Load() {
		return
	}
	ms := row.ms()
	if r.pendingMs == 0 {
		l.mu.Lock()
		r.pendingMs = max(ms, l.markMs)
		l.pending[r] = r.pendingMs
		l.mu.Unlock()
	}
	if ms < r.pendingMs {
		row.TsUnixSec = uint32(r.pendingMs / 1000)
		if row.TsUnixMs != 0 {
			row.TsUnixMs = r.pendingMs
		}
	}
}

// What a drain is for: a tick or Stop, a retired app's late requests (an empty
// window is then none at all), or the last word of the process.
type drainKind int

const (
	drainTick drainKind = iota
	drainRetired
	drainFinal
)

// take ends r's window and gives it a number. A window that won't name itself
// (its app doesn't count) and holds requests uses one up all the same: the app
// then sees that it doesn't know that window. Caller holds r.mu.
func (l *windowLedger) take(r *requestEventRecorder, kind drainKind) *windowRow {
	if !l.started.Load() {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	empty := r.pendingMs == 0
	r.pendingMs = 0
	delete(l.pending, r)
	if empty && (r.tool == nil || kind == drainRetired) {
		return nil
	}
	now := ledgerNow()
	if now < l.markMs-ledgerClockBackMs {
		l.restartLocked(now)
	}
	now = max(now, l.markMs)
	l.seq++
	w := &windowRow{Process: l.process, Seq: l.seq, Prev: l.held, SinceMs: l.sinceMs, FromMs: l.markMs, AtMs: now, ThroughMs: now,
		Hours: []int64{}, Rows: []uint64{}, Records: []uint64{}}
	for _, ms := range l.pending {
		w.ThroughMs = min(w.ThroughMs, ms)
	}
	l.markMs = now
	if !empty {
		l.held = l.seq
	}
	if r.tool == nil {
		return nil
	}
	if kind == drainFinal {
		w.Final, w.Open = len(l.pending) == 0, l.open.Load()
	}
	return w
}

// goodbye runs once Caddy has stopped every app, the HTTP servers included,
// right before the process exits. It sends what the requests that ended since
// the last flush left, and that nothing follows.
func (l *windowLedger) goodbye(ctx context.Context) {
	l.mu.Lock()
	a := l.app
	l.mu.Unlock()
	if a == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, goodbyeTimeout)
	defer cancel()
	a.httpDeliveryMu.Lock()
	late, running := a.httpDeliveryDone, a.httpDeliveryRunning
	a.httpDeliveryMu.Unlock()
	if running {
		select {
		case <-late:
		case <-ctx.Done():
		}
	}
	parts, _, health, ok := a.drainParts(drainFinal)
	if !ok {
		return
	}
	j := newShipJob(parts, 1, health)
	if err := a.shipParts(ctx, ctx, j); err != nil {
		a.dropRows(j.lose(domainHealthDropDelivery), "", err)
	}
}

// goodbyeTimeout leaves room in the 5 s that Fly gives a stopping machine.
var goodbyeTimeout = 1500 * time.Millisecond

// tally states what the window sends, per hour.
func (w *windowRow) tally(l *requestLoss, rows []requestEventRow) {
	w.PS, w.MachineID, w.FirstMs, w.LastMs, w.Lost = l.PS, l.MachineID, l.FirstMs, l.LastMs, l.lost()
	at := func(hour int64) int {
		for i, h := range w.Hours {
			if h == hour {
				return i
			}
		}
		w.Hours, w.Rows, w.Records = append(w.Hours, hour), append(w.Rows, 0), append(w.Records, 0)
		return len(w.Hours) - 1
	}
	for i := range rows {
		w.Rows[at(rows[i].ms()/hourMs)]++
	}
	if t := l.totals; l.claimed() {
		w.ToolVersion = t.tool.version
		for i := range t.n {
			w.Records[at(int64(t.at(uint32(i)).key.hour))]++
		}
		for h := l.firstHour(); t.left != nil && h <= l.lastHour(); h++ {
			w.Records[at(h)]++
		}
	}
}

// rowCount is how many rows the window sends besides its request rows.
func (w *windowRow) rowCount() int {
	if w == nil {
		return 0
	}
	n := 1
	for _, r := range w.Records {
		n += int(r)
	}
	return n
}

func encodeWindowLedgerRow(w io.Writer, row *windowRow) error {
	row.Type, row.Ts = "request_window", time.UnixMilli(row.AtMs).UTC().Format(time.RFC3339)
	line, err := json.Marshal(row)
	if err == nil {
		_, err = w.Write(append(line, '\n'))
	}
	return err
}
