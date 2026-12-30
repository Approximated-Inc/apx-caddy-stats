package apxstats

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"
)

// The app refuses a body over 16 MiB gzipped or 64 MiB inflated with a 413,
// before it stores a row. A flush within both limits goes out as the one
// body it always was. A larger flush is encoded again into parts as full as
// the limits allow, so it costs the fewest POSTs against the app's batch
// rate limit: the inflated count is exact, and the gzipped count can lag by
// what the compressor still holds, which gzipSlack covers.
const (
	ingestMaxGzipBytes = 16 << 20
	ingestMaxRawBytes  = 64 << 20
	// gzipSlack covers what flate holds before writing (a 64 KiB window and
	// one block of 16K tokens, a few hundred KiB at most) and the trailer.
	gzipSlack = 1 << 20
	// maxHalvings bounds how often one flush's parts are halved after a 413:
	// isolating one oversized row among a million takes 20.
	maxHalvings = 64
)

// batchLimits caps one body. Zero means one body, however large.
type batchLimits struct{ raw, gz int }

var ingestLimits = batchLimits{raw: ingestMaxRawBytes, gz: ingestMaxGzipBytes}

// errOverLimits ends the first, unsplit encode of a flush that will not fit.
var errOverLimits = errors.New("flush over the ingest limits")

// batchPart is one gzipped body of a flush, with what its job settles by the
// part's own rows when it arrives or is lost.
type batchPart struct {
	body   []byte
	rows   int
	health int // domain-health rows
	// split: written in ship order by a split encode (see encodeRowsTo), so
	// it may be halved after a 413.
	split bool
	// minutes of its non-page challenge rows and the loss rows it holds: a
	// lost part returns them to the loss map.
	minutes, losses []challengeLossEntry
	// reports are the request_loss rows it holds, events its request events
	// and window theirs: a lost part puts both back (loseRequestRows).
	reports []requestLoss
	events  int
	window  requestLoss
	// wafGateTotal is the cumulative total of any waf_gate row in this part,
	// so a dropped part can reset last-sent state and retry on the next flush.
	wafGateTotal uint64
}

// fail returns the part's challenge minutes and loss rows to the loss map,
// and reports its request events as lost.
func (p *batchPart) fail() {
	if p.wafGateTotal > 0 {
		wafGate.onDrop(p.wafGateTotal)
	}
	loseRequestRows(p.reports, p.window, p.events)
	for _, e := range p.minutes {
		addChallengeLoss(e.ps, e.minute, e.count)
	}
	for _, e := range p.losses {
		addChallengeLoss(e.ps, e.minute, e.count)
	}
}

func addMinute(m []challengeLossEntry, ps, minute uint32, n uint64) []challengeLossEntry {
	for i := range m {
		if m[i].ps == ps && m[i].minute == minute {
			m[i].count += n
			return m
		}
	}
	return append(m, challengeLossEntry{ps: ps, minute: minute, count: n})
}

// partWriter writes rows into gzipped parts and starts a new part before a
// row that would take the current one past cut. Every encoder writes one row
// per Write (the domain-health frame is one Write), so parts end on row
// boundaries. With abort set it never cuts, and fails with errOverLimits
// once the body is past abort.
type partWriter struct {
	cut, abort batchLimits
	buf        *partBuf
	gz         *gzip.Writer
	raw        int
	cur        batchPart
	parts      []batchPart
	window     requestLoss // of the flush's request events
	hold       bool        // inside a group cutBefore made room for: never cut
	measure    *gzip.Writer
}

func newPartWriter(cut, abort batchLimits) *partWriter {
	w := &partWriter{cut: cut, abort: abort}
	w.buf = w.newBuf()
	w.gz = gzip.NewWriter(w.buf)
	return w
}

// splitWriter is the writer for a flush's second encode, into parts. It
// takes over the refused first encode's buffer and compressor, so the
// second encode does not allocate another body's worth while the first
// awaits collection.
func (first *partWriter) splitWriter(limits batchLimits) *partWriter {
	w := &partWriter{cut: limits, gz: first.gz}
	w.buf = w.newBuf()
	w.buf.b = first.buf.b[:0]
	first.buf.b, first.gz = nil, nil
	w.gz.Reset(w.buf)
	return w
}

func (w *partWriter) newBuf() *partBuf {
	return &partBuf{max: max(w.cut.gz, w.abort.gz), hard: w.abort.gz > 0}
}

func (w *partWriter) Write(p []byte) (int, error) {
	if w.abort.raw > 0 && (w.raw+len(p) > w.abort.raw || len(w.buf.b) > w.abort.gz) {
		return 0, errOverLimits
	}
	if !w.hold {
		if err := w.cutBefore(len(p)); err != nil {
			return 0, err
		}
	}
	n, err := w.gz.Write(p)
	w.raw += n
	rows := bytes.Count(p[:n], newlineBytes)
	w.cur.rows += rows
	if bytes.HasPrefix(p, eventRowPrefix) {
		w.cur.events += rows
	}
	return n, err
}

var newlineBytes = []byte{'\n'}

// cutBefore closes the part when n more raw bytes might not fit in it.
func (w *partWriter) cutBefore(n int) error {
	if w.raw > 0 && w.cut.raw > 0 && (w.raw+n > w.cut.raw || len(w.buf.b)+n+gzipSlack > w.cut.gz) {
		if err := w.close(); err != nil {
			return err
		}
		w.gz.Reset(w.buf)
		metricSplitBodies.Inc()
	}
	return nil
}

// partBuf is a part's gzip sink. It doubles like bytes.Buffer but stops at
// max, so a part near the limit does not sit in twice its size; past max
// (one row larger than a part) it doubles again. A hard buffer (the first,
// unsplit encode) refuses to pass max: that body is about to be dropped.
type partBuf struct {
	b    []byte
	max  int
	hard bool
}

func (p *partBuf) Write(x []byte) (int, error) {
	if need := len(p.b) + len(x); p.hard && need > p.max {
		return 0, errOverLimits
	} else if need > cap(p.b) {
		c := max(2*cap(p.b), need, 512)
		if need <= p.max {
			c = min(c, p.max)
		}
		p.b = append(make([]byte, 0, c), p.b...)
	}
	p.b = append(p.b, x...)
	return len(x), nil
}

func (w *partWriter) close() error {
	if err := w.gz.Close(); err != nil {
		return err
	}
	w.cur.body = w.buf.b
	if cap(w.cur.body) > 2*len(w.cur.body) {
		// A small part in a large buffer (the first encode's): keep only
		// what it holds while it waits.
		w.cur.body = append([]byte(nil), w.cur.body...)
	}
	w.cur.split = w.cut.raw > 0
	w.cur.window = w.window
	w.parts = append(w.parts, w.cur)
	w.cur, w.raw, w.buf = batchPart{}, 0, w.newBuf()
	return nil
}

// finish closes the last part and returns the parts in the order written,
// which is the order they ship (see encodeRowsTo).
func (w *partWriter) finish() ([]batchPart, error) {
	if err := w.close(); err != nil {
		return nil, err
	}
	if w.abort.gz > 0 && len(w.parts[0].body) > w.abort.gz {
		return nil, errOverLimits
	}
	return w.parts, nil
}

// groupBufMax bounds the encoded IP group writeEventsByIP keeps to write
// whole; a larger group is measured and then encoded again.
const groupBufMax = 256 << 10

// writeEventsByIP writes a split flush's request events grouped by client
// IP, each IP's in record order and in one part: the app's request-event
// budget takes or refuses a body's events whole, so a lost or refused part
// loses an IP's events of the flush whole, as main loses the flush. The
// central decision compares an IP's errors with its other requests. Parts
// are packed in IP order. Only an IP too large for one part is cut, by
// time. A group up to groupBufMax is encoded once into a reused buffer; a
// larger one is measured row by row first, so no large group is held.
func (w *partWriter) writeEventsByIP(ps uint32, rows []requestEventRow) error {
	idx := make([]int32, len(rows))
	for i := range idx {
		idx[i] = int32(i)
	}
	sort.SliceStable(idx, func(a, b int) bool { return rows[idx[a]].ClientIP < rows[idx[b]].ClientIP })
	limit := min(w.cut.raw, w.cut.gz-gzipSlack)
	var group, scratch bytes.Buffer
	for start := 0; start < len(idx); {
		ip := rows[idx[start]].ClientIP
		end := start + 1
		for end < len(idx) && rows[idx[end]].ClientIP == ip {
			end++
		}
		g := idx[start:end]
		start = end
		group.Reset()
		n := 0
		for ; n < len(g) && group.Len() <= groupBufMax; n++ {
			if err := encodeRequestEventRow(&group, ps, rows[g[n]]); err != nil {
				return err
			}
		}
		if n == len(g) && group.Len() <= limit {
			// One Write: a part is cut before it, never inside it.
			if _, err := w.Write(group.Bytes()); err != nil {
				return err
			}
			continue
		}
		size := group.Len()
		for _, i := range g[n:] {
			if size > limit {
				break
			}
			scratch.Reset()
			if err := encodeRequestEventRow(&scratch, ps, rows[i]); err != nil {
				return err
			}
			size += scratch.Len()
		}
		if size <= limit {
			if err := w.cutBefore(size); err != nil {
				return err
			}
			w.hold = true
		} else {
			// Too large to share a part: it starts one of its own. If it fits
			// one alone by the app's real limits it is held whole there;
			// otherwise it is cut only where a part can hold no more.
			alone, err := w.fitsAlone(ps, rows, g)
			if err != nil {
				return err
			}
			if err := w.cutBefore(w.cut.raw + 1); err != nil {
				return err
			}
			w.hold = alone
		}
		for _, i := range g {
			if err := encodeRequestEventRow(w, ps, rows[i]); err != nil {
				w.hold = false
				return err
			}
		}
		w.hold = false
	}
	return nil
}

// fitsAlone reports whether rows g, alone in a part, fit both limits: it
// compresses them as that part would, into a counter, stopping once either
// limit is passed. It writes row by row, as the part does: gzip output can
// depend on the sizes of the writes, and the same writes give the part's
// exact size.
func (w *partWriter) fitsAlone(ps uint32, rows []requestEventRow, g []int32) (bool, error) {
	var c countWriter
	if w.measure == nil {
		w.measure = gzip.NewWriter(&c)
	} else {
		w.measure.Reset(&c)
	}
	raw := 0
	var row bytes.Buffer
	for _, i := range g {
		row.Reset()
		if err := encodeRequestEventRow(&row, ps, rows[i]); err != nil {
			return false, err
		}
		if raw += row.Len(); raw > w.cut.raw || c.n > w.cut.gz {
			return false, nil
		}
		if _, err := w.measure.Write(row.Bytes()); err != nil {
			return false, err
		}
	}
	if err := w.measure.Close(); err != nil {
		return false, err
	}
	return c.n <= w.cut.gz, nil
}

type countWriter struct{ n int }

func (c *countWriter) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

// errIngestTooLarge is the app's 413: it stored nothing from the body.
var errIngestTooLarge = errors.New("ingest 413")

func isTooLarge(err error) bool {
	pe, ok := err.(permanentErr)
	return ok && pe.error == errIngestTooLarge
}

// halveAt is where to halve p, in rows: the row boundary nearest the middle
// that is not inside one IP's run of request events. A part that is one
// IP's run is cut in the middle, by time: as the app sees it, that IP fits
// in no body.
func halveAt(p batchPart) (int, error) {
	mid, best := p.rows/2, -1
	prevIP, prevEvent := "", false
	err := rowStarts(p.body, func(k int, row []byte) {
		ip, event := eventIP(row)
		if k > 0 && !(event && prevEvent && ip == prevIP) && (best < 0 || abs(k-mid) < abs(best-mid)) {
			best = k
		}
		prevIP, prevEvent = ip, event
	})
	if best < 0 {
		best = mid
	}
	return best, err
}

var eventRowPrefix, clientIPKey = []byte(`{"_type":"request_event"`), []byte(`"client_ip":"`)

// eventIP reads a request event row's client IP from the row's start.
func eventIP(row []byte) (string, bool) {
	if !bytes.HasPrefix(row, eventRowPrefix) {
		return "", false
	}
	i := bytes.Index(row, clientIPKey)
	if i < 0 {
		return "", true
	}
	v := row[i+len(clientIPKey):]
	if j := bytes.IndexByte(v, '"'); j >= 0 {
		v = v[:j]
	}
	return string(v), true
}

func abs(n int) int { return max(n, -n) }

// rowStarts calls f with each row's index and its first bytes (up to 64
// KiB, enough for a request event's client IP).
func rowStarts(body []byte, f func(k int, start []byte)) error {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(zr, 64<<10)
	for k, lineStart := 0, true; ; {
		chunk, err := br.ReadSlice('\n')
		if lineStart && len(chunk) > 0 {
			f(k, chunk)
			k++
		}
		lineStart = err != bufio.ErrBufferFull
		switch {
		case err == io.EOF:
			return nil
		case err != nil && err != bufio.ErrBufferFull:
			return err
		}
	}
}

// halve splits a split part after its first at rows into two bodies, the
// first shipped first. Each half's health rows, challenge minutes, loss rows
// and request events are read back from its own rows.
func halve(p batchPart, at int) ([2]batchPart, error) {
	out := [2]batchPart{{split: true, window: p.window}, {split: true, window: p.window}}
	zr, err := gzip.NewReader(bytes.NewReader(p.body))
	if err != nil {
		return out, err
	}
	br := bufio.NewReaderSize(zr, 64<<10)
	bufs := [2]*bytes.Buffer{new(bytes.Buffer), new(bytes.Buffer)}
	gz := gzip.NewWriter(bufs[0])
	i, lineStart := 0, true
	for {
		chunk, err := br.ReadSlice('\n')
		if lineStart && len(chunk) > 0 {
			if nerr := out[i].note(chunk); nerr != nil {
				return out, nerr
			}
		}
		lineStart = err != bufio.ErrBufferFull
		if _, werr := gz.Write(chunk); werr != nil {
			return out, werr
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		out[i].rows++
		if i == 0 && out[0].rows == at {
			if err := gz.Close(); err != nil {
				return out, err
			}
			i = 1
			gz.Reset(bufs[1])
		}
	}
	if err := gz.Close(); err != nil {
		return out, err
	}
	for k := range out {
		out[k].body = bufs[k].Bytes()
	}
	return out, nil
}

var (
	healthRowPrefix    = []byte(`{"_type":"domain_health"`)
	challengeRowPrefix = []byte(`{"_type":"challenge_attempt"`)
	lossRowPrefix      = []byte(`{"_type":"challenge_loss"`)
	reportRowPrefix    = []byte(`{"_type":"request_loss"`)
	wafGateRowPrefix   = []byte(`{"_type":"waf_gate"`)
)

// note adds what a row the encoder wrote means to the part's settlement,
// the same the encoder notes as it writes.
func (p *batchPart) note(row []byte) error {
	switch {
	case bytes.HasPrefix(row, healthRowPrefix):
		p.health++
	case bytes.HasPrefix(row, wafGateRowPrefix):
		var r struct {
			Why    map[string]uint64 `json:"why"`
			Missed map[string]uint64 `json:"missed"`
			Closed map[string]uint64 `json:"closed"`
		}
		if err := json.Unmarshal(row, &r); err != nil {
			return err
		}
		var total uint64
		for _, n := range r.Why {
			total += n
		}
		for _, n := range r.Missed {
			total += n
		}
		for _, n := range r.Closed {
			total += n
		}
		p.wafGateTotal = total
	case bytes.HasPrefix(row, eventRowPrefix):
		p.events++
	case bytes.HasPrefix(row, reportRowPrefix):
		var l requestLoss
		if err := json.Unmarshal(row, &l); err != nil {
			return err
		}
		p.reports = append(p.reports, l)
	case bytes.HasPrefix(row, challengeRowPrefix), bytes.HasPrefix(row, lossRowPrefix):
		var r struct {
			Ts       string `json:"ts"`
			PS       uint32 `json:"proxy_server_id"`
			Outcome  string `json:"outcome"`
			Source   string `json:"source"`
			Attempts uint64 `json:"attempt_count"`
			Lost     uint64 `json:"lost_count"`
		}
		if err := json.Unmarshal(row, &r); err != nil {
			return err
		}
		ts, err := time.Parse(time.RFC3339, r.Ts)
		if err != nil {
			return err
		}
		minute := uint32(ts.Unix() / 60)
		if bytes.HasPrefix(row, lossRowPrefix) {
			p.losses = append(p.losses, challengeLossEntry{ps: r.PS, minute: minute, count: r.Lost})
		} else if !isChallengePageOutcome(r.Outcome, r.Source) {
			p.minutes = addMinute(p.minutes, r.PS, minute, r.Attempts)
		}
	}
	return nil
}

func newShipJob(parts []batchPart, retries int, health *domainHealthLease) *shipJob {
	j := &shipJob{parts: parts, retries: retries, health: health}
	for _, p := range parts {
		j.rows += p.rows
		j.healthLeft += p.health
	}
	if j.healthLeft == 0 {
		health.release() // no health row to lose
	}
	return j
}

// settle records that p arrived (ok) or was lost. A lost part returns its
// own challenge carry. The health lease is settled once, when the last part
// holding health rows settles: released, or dropped counting the health
// rows lost.
func (j *shipJob) settle(p batchPart, ok bool, reason domainHealthDropReason) {
	if ok {
		if p.wafGateTotal > 0 {
			wafGate.onAck(p.wafGateTotal)
		}
	} else {
		p.fail()
		j.healthLost += p.health
	}
	if p.health == 0 {
		return
	}
	if j.healthLeft -= p.health; j.healthLeft == 0 && j.health.release() {
		countDomainHealthDrop(reason, int64(j.healthLost))
	}
}

// lose settles every part still held as lost and returns their rows.
func (j *shipJob) lose(reason domainHealthDropReason) int {
	rows := j.rows
	for _, p := range j.parts {
		j.settle(p, false, reason)
	}
	j.parts, j.rows = nil, 0
	return rows
}

// errFlushBudget: a part or retry would start past the time one body had.
var errFlushBudget = errors.New("flush ship budget spent")
