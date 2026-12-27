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
	// minutes of its non-page challenge rows and the loss rows it holds: a
	// lost part returns them to the loss map.
	minutes, losses []challengeLossEntry
}

// fail returns the part's challenge minutes and loss rows to the loss map.
func (p *batchPart) fail() {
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
	hold       bool // inside a group cutBefore made room for: never cut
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
	w.cur.rows += bytes.Count(p[:n], newlineBytes)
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
	w.parts = append(w.parts, w.cur)
	w.cur, w.raw, w.buf = batchPart{}, 0, w.newBuf()
	return nil
}

// finish closes the last part and returns the parts last first. The encoder
// writes what the central decision and the detectors read after the
// counters and uniques, so shipping the tail first keeps that evidence when
// later parts are lost: domain health and node state, layer 4 blocks,
// request events, edge verify, challenge loss and attempts, WAF detections,
// TLS fingerprints, layer 4 traffic, then uniques and counters.
func (w *partWriter) finish() ([]batchPart, error) {
	if err := w.close(); err != nil {
		return nil, err
	}
	if w.abort.gz > 0 && len(w.parts[0].body) > w.abort.gz {
		return nil, errOverLimits
	}
	for i, j := 0, len(w.parts)-1; i < j; i, j = i+1, j-1 {
		w.parts[i], w.parts[j] = w.parts[j], w.parts[i]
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

// errIngestTooLarge is the app's 413: it stored nothing from the body.
var errIngestTooLarge = errors.New("ingest 413")

func isTooLarge(err error) bool {
	pe, ok := err.(permanentErr)
	return ok && pe.error == errIngestTooLarge
}

// halve splits a part at its middle row into two bodies, the second half
// first (ship order, see finish). Each half's health rows, challenge minutes
// and loss rows are read back from its own rows.
func halve(p batchPart) ([2]batchPart, error) {
	var out [2]batchPart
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
		if i == 0 && out[0].rows == p.rows/2 {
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
	out[0], out[1] = out[1], out[0]
	return out, nil
}

var (
	healthRowPrefix    = []byte(`{"_type":"domain_health"`)
	challengeRowPrefix = []byte(`{"_type":"challenge_attempt"`)
	lossRowPrefix      = []byte(`{"_type":"challenge_loss"`)
)

// note adds what a row the encoder wrote means to the part's settlement,
// the same the encoder notes as it writes.
func (p *batchPart) note(row []byte) error {
	switch {
	case bytes.HasPrefix(row, healthRowPrefix):
		p.health++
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
	if !ok {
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
	j.account()
	return rows
}

// errFlushBudget: a part or retry would start past the time one body had.
var errFlushBudget = errors.New("flush ship budget spent")
