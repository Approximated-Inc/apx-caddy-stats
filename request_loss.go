package apxstats

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

// requestLossMaxPending bounds the reports waiting for a flush: half a day
// of windows that all lost rows.
const requestLossMaxPending = 1440

// requestLoss is one flush window of request events, with the rows left out
// of it by reason. A window with any becomes one `request_loss` row, and the
// app then judges no share of a visitor's requests in the hours it touches.
type requestLoss struct {
	Type      string `json:"_type"`
	Ts        string `json:"ts"` // LastMs, as every row carries a ts
	PS        uint32 `json:"proxy_server_id"`
	MachineID string `json:"machine_id"`
	// WindowID is the window's own, so a report that arrives twice counts once.
	WindowID string `json:"window_id"`
	// First and last request time of every row of the window, kept or not.
	FirstMs int64 `json:"first_ts_ms"`
	LastMs  int64 `json:"last_ts_ms"`

	Sampled     uint64 `json:"sampled"`     // sampled out by number (load or memory pressure)
	BufferFull  uint64 `json:"buffer_full"` // the buffer was at its row cap
	Memory      uint64 `json:"memory"`      // past the buffer's share or the process's ceiling
	Undelivered uint64 `json:"undelivered"` // kept, but their batch or part never arrived

	// Visitors is how many visitor_total records the window sends, with the
	// version of the tool list they were counted by (visitor_totals.go). Absent
	// without totals.
	Visitors    uint64 `json:"visitors,omitempty"`
	ToolVersion string `json:"tool_version,omitempty"`

	reserve int            // bytes the kept rows hold of the recorder's reserve
	totals  *visitorTotals // of the window just drained only
	counted bool           // its recorder counts the visitors of a lossy window
}

// saw widens the window to a row the recorder was handed.
func (l *requestLoss) saw(row *requestEventRow) {
	ms := row.TsUnixMs
	if ms == 0 {
		ms = int64(row.TsUnixSec) * 1000 // legacy rows carry seconds only
	}
	if l.FirstMs == 0 || ms < l.FirstMs {
		l.FirstMs = ms
	}
	l.LastMs = max(l.LastMs, ms)
}

func (l *requestLoss) add(o requestLoss) {
	l.Sampled += o.Sampled
	l.BufferFull += o.BufferFull
	l.Memory += o.Memory
	l.Undelivered += o.Undelivered
}

func (l requestLoss) lost() uint64 { return l.Sampled + l.BufferFull + l.Memory + l.Undelivered }

func newRequestWindowID() string { return fmt.Sprintf("%016x", rand.Uint64()) }

// pendingRequestLoss holds the reports no flush has delivered yet. Like
// challengeLoss it is process-wide: a retired instance's failed delivery puts
// its reports back for whichever instance flushes next. Not covered: a
// process that ends before the next flush.
var pendingRequestLoss struct {
	mu sync.Mutex
	l  []requestLoss
}

// addRequestLoss queues a report for the next flush; a window that lost
// nothing has none. At the bound the oldest report is merged into the next
// one of its cluster, never dropped: the merged one covers both windows and
// the time between them.
func addRequestLoss(l requestLoss) {
	if l.lost() == 0 {
		return
	}
	l.totals = nil // the batch has them
	p := &pendingRequestLoss
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.l {
		if p.l[i].WindowID == l.WindowID {
			// Lost parts of one window differ in what they held, and one of the
			// two may have been merged with an older window: keep all of both.
			known := &p.l[i]
			known.FirstMs, known.LastMs = min(known.FirstMs, l.FirstMs), max(known.LastMs, l.LastMs)
			known.Sampled = max(known.Sampled, l.Sampled)
			known.BufferFull = max(known.BufferFull, l.BufferFull)
			known.Memory = max(known.Memory, l.Memory)
			known.Undelivered += l.Undelivered
			return
		}
	}
	p.l = append(p.l, l)
	oldest := -1
	for i := 0; i < len(p.l) && len(p.l) > requestLossMaxPending; i++ {
		if p.l[i].PS != l.PS {
			continue
		}
		if oldest < 0 {
			oldest = i
			continue
		}
		old, next := p.l[oldest], &p.l[i]
		old.dropTotals()
		next.dropTotals()
		next.FirstMs, next.LastMs = min(next.FirstMs, old.FirstMs), max(next.LastMs, old.LastMs)
		next.add(old)
		p.l = slices.Delete(p.l, oldest, oldest+1)
	}
}

// takeRequestLoss removes and returns one cluster's pending reports (a batch
// carries one cluster's rows only).
func takeRequestLoss(ps uint32) (out []requestLoss) {
	p := &pendingRequestLoss
	p.mu.Lock()
	defer p.mu.Unlock()
	var rest []requestLoss
	for _, l := range p.l {
		if l.PS == ps {
			out = append(out, l)
		} else {
			rest = append(rest, l)
		}
	}
	p.l = rest
	return out
}

// loseRequestRows puts back what a lost batch or part held: its reports, and
// its request events and visitor records as undelivered rows of their window.
func loseRequestRows(reports []requestLoss, window requestLoss, events int) {
	for _, l := range reports {
		l.dropTotals()
		addRequestLoss(l)
	}
	if events > 0 {
		window.dropTotals()
		window.Undelivered += uint64(events)
		addRequestLoss(window)
	}
}

// encodeRequestLossRow writes one `request_loss` NDJSON line.
func encodeRequestLossRow(w io.Writer, l requestLoss) error {
	l.Type, l.Ts = "request_loss", time.UnixMilli(l.LastMs).UTC().Format(time.RFC3339)
	line, err := json.Marshal(l)
	if err == nil {
		_, err = w.Write(append(line, '\n'))
	}
	return err
}
