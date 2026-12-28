package apxstats

import "sync"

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
// Cap: once len(rows) reaches maxRows, kept rows are dropped. Every row left
// out, for whatever reason, is counted in window (requestLoss), which drain
// returns with the rows before it starts the next window.
type requestEventRecorder struct {
	mu        sync.Mutex
	rows      []requestEventRow
	maxRows   int         // cap; drop + overflow past it
	threshold int         // sample-under-load: emits/window above this -> sample
	seen      int         // emits considered this window
	window    requestLoss // request times and rows left out this window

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

	// tool, when set, has a window that loses a row count its visitors
	// (visitor_totals.go).
	tool   *toolWords
	totals *visitorTotals
	// pendingMs is the time of the window's first request in the ledger.
	pendingMs int64
}

// newRequestEventRecorder builds a recorder capped at maxRows rows/window
// that begins sampling once threshold emits have been seen in a window.
// A threshold <= 0 disables load-based sampling (every row kept,
// SampleRate=1) — but a non-nil gov can still force sampling and drops
// under memory pressure.
func newRequestEventRecorder(maxRows, threshold int, gov *memGovernor) *requestEventRecorder {
	return &requestEventRecorder{maxRows: maxRows, threshold: threshold, gov: gov}
}

// newRequestEventRecorderV2 builds a mode_v2 recorder: served rows are kept
// unsampled (governor + cap still bound memory), non-served rows sample
// once seenBlocked passes blockedThreshold in a window. A blockedThreshold
// <= 0 disables load-based sampling for non-served rows too.
func newRequestEventRecorderV2(maxRows, blockedThreshold int, gov *memGovernor) *requestEventRecorder {
	return &requestEventRecorder{maxRows: maxRows, blockedThreshold: blockedThreshold, gov: gov, modeV2: true}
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

	ledger.stamp(r, &row)
	r.window.saw(&row)
	if r.modeV2 {
		if r.tool == nil {
			r.recordV2Locked(row)
			return
		}
		lost := r.window.lost()
		r.recordV2Locked(row)
		r.countLocked(&row, r.window.lost() > lost)
		return
	}

	// Legacy: single seen-threshold sampler over every (served-only) row.
	factor := 1
	if r.threshold > 0 && r.seen >= r.threshold {
		factor = r.seen/r.threshold + 1
	}
	r.admitLocked(row, &r.seen, factor)
}

// recordV2Locked applies disposition-aware sampling. Caller holds r.mu.
func (r *requestEventRecorder) recordV2Locked(row requestEventRow) {
	if row.Disposition == dispServed {
		// Served: UNSAMPLED by threshold. Only the governor's pressure floor
		// can force sampling under memory pressure; the row cap still binds.
		r.admitLocked(row, &r.seen, 1)
		return
	}

	// Non-served (blocked / rate-limited / challenge): own threshold + own
	// window counter, with the governor floor as a lower bound.
	factor := 1
	if r.blockedThreshold > 0 && r.seenBlocked >= r.blockedThreshold {
		factor = r.seenBlocked/r.blockedThreshold + 1
	}
	r.admitLocked(row, &r.seenBlocked, factor)
}

// countLocked counts row's visitor once the window has lost a row: a lost row
// at once, the kept ones from the buffer, a few with each request. The flush
// counts the rest, outside r.mu.
func (r *requestEventRecorder) countLocked(row *requestEventRow, lost bool) {
	if r.totals == nil {
		if !lost {
			return
		}
		r.totals = newVisitorTotals(r.tool, r.gov)
	}
	if lost {
		r.totals.add(row)
	}
	r.totals.fold(r.rows, totalsFoldStep)
}

// reserveLimit is how far rows may fill the request reserve: half of it is
// left for the visitors of a window that loses rows, when those are counted.
func (r *requestEventRecorder) reserveLimit() int {
	if r.tool != nil {
		return r.gov.reqReserve / 2
	}
	return r.gov.reqReserve
}

// admitLocked samples row by its load factor or the governor's pressure
// floor, whichever is higher, and appends it. While the reserve has room the
// floor doesn't apply. Caller holds r.mu.
func (r *requestEventRecorder) admitLocked(row requestEventRow, seen *int, factor int) {
	reserve := false
	if r.gov != nil {
		if pf := pressureSampleFloor(r.gov.pressure()); pf > factor {
			if reserve = r.gov.requestReserveFits(requestEventRowBytes(&row), r.reserveLimit()); !reserve {
				factor = pf
			}
		}
	}
	keep, rate := sampleDecision(*seen, factor)
	*seen++
	if keep {
		r.appendLocked(row, rate, reserve)
	} else {
		r.window.Sampled++
	}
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
// the governor byte budget, or the reserve when asked to or when the governor
// refuses. Caller holds r.mu.
func (r *requestEventRecorder) appendLocked(row requestEventRow, rate uint16, reserve bool) {
	if len(r.rows) >= r.maxRows {
		r.window.BufferFull++
		return
	}
	if r.gov != nil {
		n := requestEventRowBytes(&row)
		switch {
		case !reserve && r.gov.tryReserve(n):
			r.reservedBytes += n
		case r.gov.takeRequestReserve(n, r.reserveLimit()):
			r.window.reserve += n
		default:
			r.window.Memory++
			return
		}
	}
	row.SampleRate = rate
	r.rows = append(r.rows, row)
}

// drain swaps out the accumulated rows, releases this window's governor
// reservation, and resets the window, returning the rows plus the window's
// request times and what was left out of it. Rows from the reserve keep their
// bytes until releaseRequestReserve(window).
func (r *requestEventRecorder) drain() ([]requestEventRow, requestLoss) { return r.drainAs(drainTick) }

func (r *requestEventRecorder) drainAs(kind drainKind) ([]requestEventRow, requestLoss) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows := r.rows
	window := r.window
	window.totals, window.row = r.totals, ledger.take(r, kind)
	if r.gov != nil && r.reservedBytes > 0 {
		r.gov.release(r.reservedBytes)
	}
	r.reservedBytes = 0
	r.rows = nil
	r.seen = 0
	r.seenBlocked = 0
	r.window = requestLoss{}
	r.totals = nil
	return rows, window
}
