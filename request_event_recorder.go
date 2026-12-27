package apxstats

import (
	"math"
	"math/rand/v2"
	"sync"
)

// requestEventRecorder accumulates raw request_event rows into a flat append
// buffer per flush window. In mode_v2 every disposition flows through record
// (no served-only filter at the handler). The legacy (non-v2) recorder still
// expects a served-only stream filtered upstream.
//
// Sample-under-load (deterministic): seen counts the emits considered this
// window. Once seen >= threshold a row is kept only when seen % n == 0, with
// n := seen/threshold + 1, and stamped SampleRate=n.
//
// Thinning: when the buffer can't take another row, the whole window is
// thinned rather than its end refused, or a visitor's early errors would
// arrive without the later successes. A random half of the buffered rows is
// dropped, the rest doubles its SampleRate, and from then on a new row is kept
// with chance 1/every and weighs that much. It repeats when the buffer fills
// again, so what a window ships is an even sample of it. Random and not every
// second row, which would keep all errors of a client that alternates.
//
// The halving runs along with the requests, thinStep rows for each, as they
// wait on mu.
type requestEventRecorder struct {
	mu        sync.Mutex
	rows      []requestEventRow
	maxRows   int    // rows held before the window is thinned
	threshold int    // sample-under-load: emits/window above this -> sample
	seen      int    // emits considered this window
	overflow  uint64 // rows refused, only once every is at maxEvery

	// every is the thinning rate of the window. While thinning is true a
	// halving is under way: rows[w:r] are free and rows[r:] not yet thinned.
	every    int
	thinning bool
	w, r     int

	// gov, when set, byte-bounds the buffer (fits). nil = ungoverned (tests).
	gov           *memGovernor
	reservedBytes int // governor bytes held; released at drain
	peakBytes     int // the most reservedBytes was this window

	// mode_v2: served rows bypass the seen-threshold sampler entirely while
	// non-served (blocked/rate-limited/challenge) rows use blockedThreshold
	// with their own seenBlocked window counter. Thinning applies to both.
	modeV2           bool
	blockedThreshold int
	seenBlocked      int
}

const (
	// thinStep is how many buffered rows one request halves: enough to free
	// far more than the request adds, under a microsecond of work.
	thinStep = 64
	// maxEvery is the last thinning rate SampleRate (16 bits) can hold.
	maxEvery = 1 << 15

	// bufferFloorFraction of the machine's memory is the buffer's own (4 MB of
	// 256 MB), whatever else is short: thinning a nearly empty buffer frees
	// nothing.
	bufferFloorFraction = 1.0 / 64
	// growthPressureLimit is the governor pressure past which the buffer stops
	// growing. The rest stays free for the other governed buffers.
	growthPressureLimit = 0.85
)

// newRequestEventRecorder builds a recorder holding at most maxRows rows that
// begins sampling once threshold emits have been seen in a window. A threshold
// <= 0 disables load-based sampling, but a full buffer is still thinned.
func newRequestEventRecorder(maxRows, threshold int, gov *memGovernor) *requestEventRecorder {
	return &requestEventRecorder{maxRows: maxRows, threshold: threshold, gov: gov, every: 1}
}

// newRequestEventRecorderV2 builds a mode_v2 recorder: served rows are sampled
// by thinning alone, non-served rows also once seenBlocked passes
// blockedThreshold in a window (<= 0 disables that).
func newRequestEventRecorderV2(maxRows, blockedThreshold int, gov *memGovernor) *requestEventRecorder {
	return &requestEventRecorder{maxRows: maxRows, blockedThreshold: blockedThreshold, gov: gov, modeV2: true, every: 1}
}

// requestEventRowFixedBytes over-approximates the in-memory fixed cost of
// one buffered row (unsafe.Sizeof(requestEventRow{}) plus append slack).
// Pinned by TestRowFixedBytesCoverStructSizes against the real Sizeof.
// Bumped from 192 when the mode_v2 fields (TsUnixMs/MachineID/MachineSeq/
// Disposition/Host/V2) were added, then to 336 for UpstreamFailureReason
// and 352 for RequestID.
const requestEventRowFixedBytes = 352

// requestEventRowBytes approximates the resident bytes one buffered row
// holds: the fixed struct size plus every string field's backing bytes.
func requestEventRowBytes(row *requestEventRow) int {
	return requestEventRowFixedBytes +
		len(row.ClientIP) + len(row.ForwardedIP) + len(row.FrontProxy) +
		len(row.Method) + len(row.Path) + len(row.PathBucket) +
		len(row.HTTPVersion) + len(row.UA) + len(row.Origin) +
		len(row.MachineID) + len(row.Disposition) + len(row.Host) + len(row.RequestID) + len(row.UpstreamFailureReason)
}

// record considers one row for the current window.
func (r *requestEventRecorder) record(row requestEventRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.thinning {
		r.thinLocked()
	}

	seen, threshold := &r.seen, r.threshold
	if r.modeV2 {
		threshold = 0
		if row.Disposition != dispServed {
			seen, threshold = &r.seenBlocked, r.blockedThreshold
		}
	}
	factor := 1
	if threshold > 0 && *seen >= threshold {
		factor = *seen/threshold + 1
	}
	keep, rate := sampleDecision(*seen, factor)
	*seen++
	if !keep {
		return
	}
	// The row already stands for factor rows: factor/every is what is left of
	// a chance of 1/every.
	if r.every > factor && !row.TestRequest {
		if rand.IntN(r.every) >= factor {
			return
		}
		rate = uint16(r.every)
	}
	r.appendLocked(row, rate)
}

// sampleDecision applies the deterministic 1-in-factor keep rule for the
// given per-window seen count. factor<=1 keeps every row at SampleRate=1.
func sampleDecision(seen, factor int) (keep bool, rate uint16) {
	if factor <= 1 {
		return true, 1
	}
	if seen%factor == 0 {
		return true, uint16(min(factor, math.MaxUint16))
	}
	return false, 0
}

// appendLocked stamps SampleRate and buffers the row. When it doesn't fit, a
// halving starts, which this row is part of. While one runs a row is taken
// without asking: each step frees about 32 for the one added. Caller holds
// r.mu.
func (r *requestEventRecorder) appendLocked(row requestEventRow, rate uint16) {
	n := requestEventRowBytes(&row)
	if !r.thinning && !r.fits(n) {
		if r.every >= maxEvery {
			r.overflow++
			return
		}
		r.every *= 2
		r.thinning, r.w, r.r = true, 0, 0
		r.thinLocked()
		if !row.TestRequest {
			if rand.Uint32()&1 == 0 {
				return
			}
			rate = doubled(rate)
		}
	}
	if r.gov != nil {
		r.gov.bufferBytes.Add(int64(n))
		r.reservedBytes += n
		r.peakBytes = max(r.peakBytes, r.reservedBytes)
	}
	row.SampleRate = rate
	if r.thinning && r.w < r.r {
		r.rows[r.w] = row
		r.w++
		return
	}
	r.rows = append(r.rows, row)
}

// fits reports whether the buffer may take n more bytes. Its floor always
// may. Above it the governed buffers together stay under growthPressureLimit
// of their share, and while the process is short of memory the buffer refills
// only to the size it had: what a halving frees goes to the next rows.
func (r *requestEventRecorder) fits(n int) bool {
	if len(r.rows) >= r.maxRows {
		return false
	}
	g := r.gov
	if g == nil {
		return true
	}
	own := r.reservedBytes + n
	if float64(own) <= bufferFloorFraction*float64(g.totalRAM) {
		return true
	}
	if float64(g.bufferBytes.Load()+int64(n)) > growthPressureLimit*float64(g.shareBudget) {
		return false
	}
	// pressure() reads low when the process was over its ceiling at the start.
	return own <= r.peakBytes || (g.pressure() < growthPressureLimit && g.cachedRSS.Load() <= g.rssCeiling)
}

// thinLocked halves the next thinStep rows. Caller holds r.mu.
func (r *requestEventRecorder) thinLocked() {
	end := min(r.r+thinStep, len(r.rows))
	w, freed := thinRows(r.rows, r.w, r.r, end)
	r.w, r.r = w, end
	if end == len(r.rows) {
		r.rows = r.rows[:w]
		r.thinning = false
	}
	if r.gov != nil {
		r.gov.release(freed)
		r.reservedBytes -= freed
	}
}

// thinRows drops a random half of rows[from:end], moves the rest to rows[w:]
// at twice its SampleRate, and returns the new w and the bytes freed. Dropped
// rows are cleared, or their strings would stay in memory. The Abuse
// Monitor's own test requests are kept as they are: they are few, nobody else
// can send them, and it looks for each one.
func thinRows(rows []requestEventRow, w, from, end int) (int, int) {
	freed := 0
	var coins uint64
	for i := from; i < end; i++ {
		if (i-from)%64 == 0 {
			coins = rand.Uint64()
		}
		row, drop := &rows[i], coins&1 == 0
		coins >>= 1
		if !row.TestRequest {
			if drop {
				freed += requestEventRowBytes(row)
				continue
			}
			row.SampleRate = doubled(row.SampleRate)
		}
		if w != i {
			rows[w] = *row
		}
		w++
	}
	clear(rows[max(w, from):end])
	return w, freed
}

// doubled is twice a sample rate, or the largest the wire field holds.
func doubled(rate uint16) uint16 { return uint16(min(2*uint32(rate), math.MaxUint16)) }

// drain swaps out the accumulated rows, releases this window's governor
// reservation and resets the window, returning the rows plus this window's
// overflow. A halving under way is finished outside the lock.
func (r *requestEventRecorder) drain() ([]requestEventRow, uint64) {
	r.mu.Lock()
	rows, overflow, thinning, w, from := r.rows, r.overflow, r.thinning, r.w, r.r
	if r.gov != nil && r.reservedBytes > 0 {
		r.gov.release(r.reservedBytes)
	}
	r.reservedBytes, r.peakBytes = 0, 0
	r.rows = nil
	r.seen, r.seenBlocked, r.overflow = 0, 0, 0
	r.every, r.thinning = 1, false
	r.mu.Unlock()

	if thinning {
		w, _ = thinRows(rows, w, from, len(rows))
		rows = rows[:w]
	}
	return rows, overflow
}
