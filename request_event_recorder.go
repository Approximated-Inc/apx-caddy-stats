package apxstats

import (
	"math"
	"math/rand/v2"
	"sync"
	"time"
)

// requestEventRecorder accumulates raw request_event rows into a flat append
// buffer per window, with a per-window sample-under-load guard plus a hard
// cap. In mode_v2 every disposition flows through record (no served-only
// filter at the handler); the recorder splits served vs. non-served
// internally (recordV2Locked) and samples each independently. The legacy
// (non-v2) recorder still expects a served-only stream filtered upstream.
//
// Sample-under-load (deterministic): seen counts emits considered this
// window. While seen < threshold (or threshold<=0) every row is kept with
// SampleRate=1. Once seen >= threshold the recorder samples: the current
// factor n := seen/threshold + 1, and the row is kept only when
// seen % n == 0, stamped SampleRate=n. The factor grows as the window
// fills, so a busier window samples harder.
//
// Cap: once len(rows) reaches maxRows, kept rows are dropped and counted
// in overflow. drain swaps out the rows and resets seen + overflow for the
// next window. A refusal can leave a visitor's early rows without the later
// ones, so drain marks each row of a window with overflow (refusedWindow).
// At the row cap every later row is refused. Near a memory limit a later row
// can still fit, and a window's first row is always kept, or a window that
// refused everything could not say so. Sampling is no refusal: a sampled row
// carries its weight.
type requestEventRecorder struct {
	mu        sync.Mutex
	rows      []requestEventRow
	maxRows   int    // cap; drop + overflow past it
	threshold int    // sample-under-load: emits/window above this -> sample
	seen      int    // emits considered this window
	overflow  uint64 // kept rows dropped at cap this window
	// lost counts this window's requests from its first refused row on that
	// have no row: refused, or skipped by sampling (their sampled row may
	// have been refused). lostOK is the part that could be a success of the
	// origin (couldBeSuccess).
	lost, lostOK uint64
	startMs      int64        // this window's start
	nowMs        func() int64 // wall clock, a seam for tests

	// gov, when set, byte-bounds the buffer: every kept row reserves its
	// approximate size via tryReserve (reject -> drop + overflow) and the
	// governor's pressure raises the minimum sample factor. nil =
	// ungoverned (tests).
	gov           *memGovernor
	reservedBytes int // governor bytes reserved this window; released at drain

	// mode_v2: served rows bypass the seen-threshold sampler entirely
	// (unsampled) while non-served (blocked/rate-limited/challenge) rows use
	// blockedThreshold with their own seenBlocked window counter. The
	// governor's pressure floor + the row cap still apply to both.
	modeV2           bool
	blockedThreshold int
	seenBlocked      int
}

// newRequestEventRecorder builds a recorder capped at maxRows rows/window
// that begins sampling once threshold emits have been seen in a window.
// A threshold <= 0 disables load-based sampling (every row kept,
// SampleRate=1) — but a non-nil gov can still force sampling and drops
// under memory pressure.
func newRequestEventRecorder(maxRows, threshold int, gov *memGovernor) *requestEventRecorder {
	return (&requestEventRecorder{maxRows: maxRows, threshold: threshold, gov: gov}).started()
}

// newRequestEventRecorderV2 builds a mode_v2 recorder: served rows are kept
// unsampled (governor + cap still bound memory), non-served rows sample
// once seenBlocked passes blockedThreshold in a window. A blockedThreshold
// <= 0 disables load-based sampling for non-served rows too.
func newRequestEventRecorderV2(maxRows, blockedThreshold int, gov *memGovernor) *requestEventRecorder {
	return (&requestEventRecorder{maxRows: maxRows, blockedThreshold: blockedThreshold, gov: gov, modeV2: true}).started()
}

func (r *requestEventRecorder) started() *requestEventRecorder {
	r.nowMs = func() int64 { return time.Now().UnixMilli() }
	r.startMs = r.nowMs()
	return r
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

// record is called once per request the handler decides to log. The caller
// builds row WITHOUT SampleRate; record computes the sample decision (in
// mode_v2, recordV2Locked splits served vs. non-served internally — no
// served-only filter is applied by the caller), stamps SampleRate on kept
// rows, and appends (or counts overflow at the row cap / governor byte
// budget).
//
// The sample factor is the MAX of the seen-based load factor and the
// governor's pressure-driven floor: as memory pressure rises past
// pressureSampleStart the recorder sheds rows progressively (a fair
// downsample Phoenix can upscale via SampleRate) rather than running
// into the hard tryReserve cliff. request_events is already a sampled
// substrate that detection never trusts for auto-blocks, so dropping
// long-tail rows under pressure is acceptable.
func (r *requestEventRecorder) record(row requestEventRow) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.modeV2 {
		r.recordV2Locked(row)
		return
	}

	// Legacy: single seen-threshold sampler over every (served-only) row.
	factor := 1
	if r.threshold > 0 && r.seen >= r.threshold {
		factor = r.seen/r.threshold + 1
	}
	if r.gov != nil {
		if pf := pressureSampleFloor(r.gov.pressure()); pf > factor {
			factor = pf
		}
	}
	keep, rate := sampleDecision(r.seen, factor)
	r.seen++
	r.keepOrSkipLocked(&row, keep, rate)
}

// recordV2Locked applies disposition-aware sampling. Caller holds r.mu.
func (r *requestEventRecorder) recordV2Locked(row requestEventRow) {
	if row.Disposition == dispServed {
		// Served: UNSAMPLED by threshold. Only the governor's pressure floor
		// can force sampling under memory pressure; the row cap still binds.
		factor := 1
		if r.gov != nil {
			if pf := pressureSampleFloor(r.gov.pressure()); pf > factor {
				factor = pf
			}
		}
		keep, rate := sampleDecision(r.seen, factor)
		r.seen++
		r.keepOrSkipLocked(&row, keep, rate)
		return
	}

	// Non-served (blocked / rate-limited / challenge): own threshold + own
	// window counter, with the governor floor as a lower bound.
	factor := 1
	if r.blockedThreshold > 0 && r.seenBlocked >= r.blockedThreshold {
		factor = r.seenBlocked/r.blockedThreshold + 1
	}
	if r.gov != nil {
		if pf := pressureSampleFloor(r.gov.pressure()); pf > factor {
			factor = pf
		}
	}
	keep, rate := sampleDecision(r.seenBlocked, factor)
	r.seenBlocked++
	r.keepOrSkipLocked(&row, keep, rate)
}

func (r *requestEventRecorder) keepOrSkipLocked(row *requestEventRow, keep bool, rate uint16) {
	if keep {
		r.appendLocked(row, rate)
	} else if r.overflow > 0 {
		r.loseLocked(row)
	}
}

func (r *requestEventRecorder) loseLocked(row *requestEventRow) {
	r.lost++
	if couldBeSuccess(row) {
		r.lostOK++
	}
}

// couldBeSuccess is the app's error share turned round: a row that share
// counts (its origin rows: not exempt, not behind a front proxy, served or
// passed on an earlier challenge) and that is no 4xx. A challenge page is a
// 200 that says nothing about the visitor.
func couldBeSuccess(row *requestEventRow) bool {
	return (row.Status < 400 || row.Status > 499) && !row.DefenseExempt && row.FrontProxy == "" &&
		(row.Disposition == dispServed || row.Disposition == dispChallengePassedPrior)
}

// sampleDecision applies the deterministic 1-in-factor keep rule for the
// given per-window seen count. factor<=1 keeps every row at SampleRate=1.
func sampleDecision(seen, factor int) (keep bool, rate uint16) {
	if factor <= 1 {
		return true, 1
	}
	if seen%factor == 0 {
		return true, uint16(factor)
	}
	return false, 0
}

// appendLocked stamps SampleRate and appends row, honoring the row cap and
// the governor byte budget. Caller holds r.mu.
func (r *requestEventRecorder) appendLocked(row *requestEventRow, rate uint16) {
	if len(r.rows) >= r.maxRows {
		r.overflow++
		r.loseLocked(row)
		return
	}
	if r.gov != nil {
		n := requestEventRowBytes(row)
		if r.gov.tryReserve(n) {
			r.reservedBytes += n
		} else if len(r.rows) > 0 {
			r.overflow++
			r.loseLocked(row)
			return
		} // else the window's first row: kept, unreserved
	}
	row.SampleRate = rate
	r.rows = append(r.rows, *row)
}

// drain swaps out the accumulated rows, releases this window's governor
// reservation, and resets the window's counters, returning the rows plus this
// window's overflow. With overflow it marks every row, outside the lock.
func (r *requestEventRecorder) drain() ([]requestEventRow, uint64) {
	rows, overflow, win := r.take()
	if overflow > 0 {
		win.ID = rand.Uint64()
		for i := range rows {
			rows[i].Window = &win
		}
	}
	return rows, overflow
}

func clampUint32(n uint64) uint32 { return uint32(min(n, math.MaxUint32)) }

func (r *requestEventRecorder) take() (rows []requestEventRow, overflow uint64, win refusedWindow) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows, overflow = r.rows, r.overflow
	win = refusedWindow{
		StartMs: r.startMs,
		EndMs:   max(r.nowMs(), r.startMs), // the wall clock can step back
		Kept:    clampUint32(uint64(len(rows))),
		Refused: clampUint32(r.lost), RefusedOK: clampUint32(r.lostOK),
	}
	r.startMs = win.EndMs
	if r.gov != nil && r.reservedBytes > 0 {
		r.gov.release(r.reservedBytes)
	}
	r.reservedBytes = 0
	r.rows = nil
	r.seen = 0
	r.seenBlocked = 0
	r.overflow, r.lost, r.lostOK = 0, 0, 0
	return rows, overflow, win
}
