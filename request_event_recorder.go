package apxstats

import (
	"math"
	"math/rand/v2"
	"strings"
	"sync"
)

// requestEventRecorder accumulates raw request_event rows per flush window, in
// record order. In mode_v2 every disposition flows through record (no
// served-only filter at the handler). The legacy (non-v2) recorder still
// expects a served-only stream filtered upstream.
//
// Sampling by number: once seen >= threshold in a window, a row is kept with
// chance 1/n, n := seen/threshold + 1.
//
// Thinning: when the buffer can't take another row, the whole window is
// thinned rather than its end refused, or a visitor's early errors would
// arrive without the later successes. A random half of the buffered rows is
// dropped, the rest doubles its SampleRate, and from then on a new row is kept
// with chance 1/every. It repeats when the buffer fills again.
//
// Both draw at random, and a row's SampleRate is n times the window's every,
// whether it came before a halving or after. On average the weights add up to
// the requests made, for every visitor and kind of request. That holds for no
// single window: a visitor's rows can all be gone. Keeping every nth row would
// keep all errors of a client that alternates.
//
// The halving runs along with the requests, which wait on mu: rowChunk rows
// for each, or as many as it takes to make room for the row. When other
// buffers took the room at once, that is all of them: up to about 2 ms for
// 200,000, and half of that for each further halving it needs.
type requestEventRecorder struct {
	mu        sync.Mutex
	rows      requestEventRows
	maxRows   int    // rows held before the window is thinned
	threshold int    // emits/window above this are sampled by number
	seen      int    // emits considered this window
	overflow  uint64 // rows refused, only once every is at maxEvery

	// every is the thinning rate of the window. While thinning is true a
	// halving is under way: rows from to on came after it began and only move
	// up. rows[w:r] are free.
	every    int
	thinning bool
	w, r, to int
	n        int // rows in use, the free ones included

	// gov, when set, byte-bounds the buffer (reserve). nil = ungoverned (tests).
	gov           *memGovernor
	reservedBytes int // held by the buffer
	chargedBytes  int // the part of it in the governed share, not the floor
	peakBytes     int // the most reservedBytes was this window

	// mode_v2: served rows are never sampled by number while non-served
	// (blocked/rate-limited/challenge) rows use blockedThreshold with their own
	// seenBlocked window counter. Thinning applies to both.
	modeV2           bool
	blockedThreshold int
	seenBlocked      int
}

// rowChunk is the size of the buffer's pieces. The buffer grows without a
// copy and a halving gives whole pieces back. It is also how many rows one
// request halves: far more than it adds, in about a microsecond.
const rowChunk = 64

// requestEventRows holds rows in pieces of rowChunk, the last one filled last.
type requestEventRows [][]requestEventRow

func (c requestEventRows) at(i int) *requestEventRow { return &c[i/rowChunk][i%rowChunk] }

func (c requestEventRows) len() int {
	if len(c) == 0 {
		return 0
	}
	return (len(c)-1)*rowChunk + len(c[len(c)-1])
}

const (
	// maxEvery is the last thinning rate SampleRate (16 bits) can hold.
	maxEvery = 1 << 15

	// bufferFloorFraction of the machine's memory (4 MB of 256 MB) is for
	// request rows alone, of all apps, beside the governed share and whatever
	// else is short: thinning a nearly empty buffer frees nothing.
	bufferFloorFraction = 1.0 / 64
	// requestShareLimit is the part of the governed share past which request
	// rows are thinned. The rest is for WAF detections and domain health,
	// which can only be refused. Sampling used to start at the same point.
	requestShareLimit = 0.70
	// growthPressureLimit is the governor pressure from which the buffer stops
	// growing. Also where sampling started.
	growthPressureLimit = 0.70
)

// newRequestEventRecorder builds a recorder holding at most maxRows rows that
// begins sampling once threshold emits have been seen in a window. A threshold
// <= 0 disables sampling by number, but a full buffer is still thinned.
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
// one buffered row (unsafe.Sizeof(requestEventRow{}) plus slack).
// Pinned by TestRowFixedBytesCoverStructSizes against the real Sizeof.
// Bumped from 192 when the mode_v2 fields (TsUnixMs/MachineID/MachineSeq/
// Disposition/Host/V2) were added, then to 336 for UpstreamFailureReason
// and 352 for RequestID.
const requestEventRowFixedBytes = 352

// requestEventRowBytes approximates the resident bytes one buffered row
// holds: the fixed struct size plus every string field's backing bytes.
func requestEventRowBytes(row *requestEventRow) int {
	return requestEventRowFixedBytes + requestEventStringBytes(row)
}

// ownStrings copies the row's strings out of the request, into one allocation.
// Even a short one can be a slice of the whole request line, which it would
// keep alive. MachineID and Disposition are the process's own.
func (row *requestEventRow) ownStrings() {
	fields := [...]*string{&row.ClientIP, &row.ForwardedIP, &row.FrontProxy, &row.Method, &row.Path, &row.PathBucket,
		&row.HTTPVersion, &row.UA, &row.Origin, &row.Host, &row.RequestID, &row.UpstreamFailureReason}
	n := 0
	for _, s := range fields {
		n += len(*s)
	}
	var b strings.Builder
	b.Grow(n)
	for _, s := range fields {
		b.WriteString(*s)
	}
	all := b.String()
	for _, s := range fields {
		*s, all = all[:len(*s)], all[len(*s):]
	}
}

// heldStringBytes covers the allocation of ownStrings, which Go rounds up by
// at most an eighth or 16 bytes.
func heldStringBytes(row *requestEventRow) int {
	n := requestEventStringBytes(row)
	return n + n/8 + 16
}

func requestEventStringBytes(row *requestEventRow) int {
	return len(row.ClientIP) + len(row.ForwardedIP) + len(row.FrontProxy) +
		len(row.Method) + len(row.Path) + len(row.PathBucket) +
		len(row.HTTPVersion) + len(row.UA) + len(row.Origin) +
		len(row.MachineID) + len(row.Disposition) + len(row.Host) + len(row.RequestID) + len(row.UpstreamFailureReason)
}

// record considers one row for the current window. The Abuse Monitor's own
// test requests are never sampled: they are few, nobody else can send them,
// and it looks for each one. Only a buffer that holds nothing else refuses one.
func (r *requestEventRecorder) record(row requestEventRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.thinning {
		r.thinLocked()
	}

	rate := 1
	if !row.TestRequest {
		seen, threshold := &r.seen, r.threshold
		if r.modeV2 {
			threshold = 0
			if row.Disposition != dispServed {
				seen, threshold = &r.seenBlocked, r.blockedThreshold
			}
		}
		if threshold > 0 {
			rate = *seen/threshold + 1
		}
		*seen++
		rate = min(rate*r.every, math.MaxUint16)
		if rate > 1 && rand.IntN(rate) > 0 {
			return
		}
	}

	size := heldStringBytes(&row)
	for !r.reserve(size) {
		if !r.thinning {
			if r.every >= maxEvery {
				r.overflow++
				return
			}
			r.every *= 2
			r.thinning, r.w, r.r, r.to = true, 0, 0, r.n
			if !row.TestRequest {
				keep, doubled := halveRow(rate, rand.Uint64()&1 == 1)
				if !keep {
					r.thinLocked()
					return
				}
				rate = doubled
			}
		}
		r.thinLocked()
	}
	row.SampleRate = uint16(rate)
	if r.n%rowChunk == 0 {
		r.rows = append(r.rows, make([]requestEventRow, rowChunk))
	}
	kept := r.rows.at(r.n)
	*kept = row
	kept.ownStrings()
	r.n++
}

// halveRow decides on a row of the given rate in a halving, with a coin. Past
// what SampleRate can hold a row is dropped less often instead.
func halveRow(rate int, coin bool) (keep bool, doubled int) {
	if 2*rate <= math.MaxUint16 {
		return coin, 2 * rate
	}
	return rand.IntN(math.MaxUint16) < rate, math.MaxUint16
}

// reserve takes a place for one more row with size bytes of strings, or
// reports that there is none. What the floor has no room for counts in the
// governed share, and while the process is short of memory the buffer only
// refills to the size it had.
func (r *requestEventRecorder) reserve(size int) bool {
	if r.n-(r.r-r.w) >= r.maxRows {
		return false
	}
	if r.n%rowChunk == 0 {
		size += rowChunk * requestEventRowFixedBytes
	}
	g := r.gov
	if g == nil {
		return true
	}
	own := r.reservedBytes + size
	if !g.reserveFloor(size) {
		// pressure() reads low when the process was over its ceiling at the start.
		if own > r.peakBytes && (g.pressure() >= growthPressureLimit || g.cachedRSS.Load() > g.rssCeiling) {
			return false
		}
		if !g.reserveRows(size) {
			return false
		}
		r.chargedBytes += size
	}
	r.reservedBytes = own
	r.peakBytes = max(r.peakBytes, own)
	return true
}

// freed gives n bytes back, those in the governed share first.
func (r *requestEventRecorder) freed(n int) {
	if r.gov == nil {
		return
	}
	charged := min(n, r.chargedBytes)
	r.gov.release(charged)
	r.gov.releaseFloor(n - charged)
	r.chargedBytes -= charged
	r.reservedBytes -= n
}

// thinLocked does the next rowChunk rows of a halving. Caller holds r.mu.
func (r *requestEventRecorder) thinLocked() {
	end := min(r.r+rowChunk, r.n)
	w, free := thinRows(r.rows, r.w, r.r, end, r.to)
	r.w, r.r = w, end
	if end == r.n {
		r.n, r.thinning, r.r = w, false, w
		last := (w + rowChunk - 1) / rowChunk
		for _, c := range r.rows[last:] {
			if c != nil {
				free += rowChunk * requestEventRowFixedBytes
			}
		}
		clear(r.rows[last:])
		r.rows = r.rows[:last]
	}
	r.freed(free)
}

// thinRows takes the rows from..end, within one piece. It drops a random half
// of those before to and doubles the SampleRate of the others, moves all that
// stay up to w, and returns the new w and the bytes freed: the strings of
// dropped rows, and the piece if it is left empty.
func thinRows(rows requestEventRows, w, from, end, to int) (int, int) {
	free := 0
	coins := rand.Uint64()
	for i := from; i < end; i++ {
		row := rows.at(i)
		if i < to && !row.TestRequest {
			keep, rate := halveRow(int(row.SampleRate), coins&1 == 1)
			coins >>= 1
			if !keep {
				free += heldStringBytes(row)
				*row = requestEventRow{}
				continue
			}
			row.SampleRate = uint16(rate)
		}
		if w != i {
			*rows.at(w) = *row
			*row = requestEventRow{}
		}
		w++
	}
	// The next step needs a piece to move rows into.
	if c, next := from/rowChunk, (w+rowChunk-1)/rowChunk; next < c && end == (c+1)*rowChunk {
		if rows[next] == nil {
			rows[next] = rows[c]
		} else {
			free += rowChunk * requestEventRowFixedBytes
		}
		rows[c] = nil
	}
	return w, free
}

// drain swaps out the accumulated rows, releases this window's governor
// reservation and resets the window, returning the rows plus this window's
// overflow. A halving under way is finished outside the lock.
func (r *requestEventRecorder) drain() (requestEventRows, uint64) {
	r.mu.Lock()
	rows, overflow, n := r.rows, r.overflow, r.n
	thinning, w, from, to := r.thinning, r.w, r.r, r.to
	r.freed(r.reservedBytes)
	r.peakBytes = 0
	r.rows, r.n = nil, 0
	r.seen, r.seenBlocked, r.overflow = 0, 0, 0
	r.every, r.thinning, r.w, r.r = 1, false, 0, 0
	r.mu.Unlock()

	for thinning && from < n {
		end := min(from+rowChunk, n)
		w, _ = thinRows(rows, w, from, end, to)
		from = end
	}
	if thinning {
		n = w
	}
	if n == 0 {
		return nil, overflow
	}
	last := (n - 1) / rowChunk
	rows = rows[:last+1]
	rows[last] = rows[last][:n-last*rowChunk]
	return rows, overflow
}
