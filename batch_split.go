package apxstats

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
)

// The app refuses a body over 16 MiB gzipped or 64 MiB inflated with a 413,
// before it stores a row. A flush over either part limit goes out as several
// bodies, each valid alone. The inflated count is exact and the gzipped one
// is short by at most gzipSlack, so the quarter left under each app limit is
// not for accuracy: it lets the app, or a proxy in front of it, lower its
// limit by up to a quarter before the 413 path is needed, for one extra POST
// per 12 MiB in a flood.
const (
	partMaxGzipBytes = 12 << 20
	partMaxRawBytes  = 48 << 20
	// gzipSlack covers what flate holds before writing (a 64 KiB window and
	// one block of 16K tokens, a few hundred KiB at most) and the trailer.
	gzipSlack = 1 << 20
	// maxHalvings bounds how often one flush's parts are halved after a 413:
	// isolating one oversized row among a million takes 20.
	maxHalvings = 64
)

// batchLimits caps one part. Zero means one body, however large.
type batchLimits struct{ raw, gz int }

var partLimits = batchLimits{raw: partMaxRawBytes, gz: partMaxGzipBytes}

// Marks of what a part holds that its job settles when it arrives or is lost.
const (
	partHealth        uint8 = 1 << iota // the domain-health frame
	partChallenge                       // challenge attempt rows
	partChallengeLoss                   // challenge loss rows
)

// batchPart is one gzipped body of a flush.
type batchPart struct {
	body  []byte
	rows  int
	marks uint8
}

// partWriter writes rows into gzipped parts and starts a new part before a
// row that would take the current one past a limit. Every encoder writes one
// row per Write (the domain-health frame is one Write), so parts end on row
// boundaries. While no part is cut the bytes are exactly the single gzip
// stream a flush always was.
type partWriter struct {
	lim   batchLimits
	buf   *partBuf
	gz    *gzip.Writer
	raw   int
	mark  uint8
	cur   batchPart
	parts []batchPart
}

func newPartWriter(lim batchLimits) *partWriter {
	buf := &partBuf{max: lim.gz}
	return &partWriter{lim: lim, buf: buf, gz: gzip.NewWriter(buf)}
}

func (w *partWriter) Write(p []byte) (int, error) {
	if w.raw > 0 && w.lim.raw > 0 && (w.raw+len(p) > w.lim.raw || len(w.buf.b)+len(p)+gzipSlack > w.lim.gz) {
		if err := w.cut(); err != nil {
			return 0, err
		}
		w.gz.Reset(w.buf)
		metricSplitBodies.Inc()
	}
	n, err := w.gz.Write(p)
	w.raw += n
	w.cur.rows += bytes.Count(p[:n], newlineBytes)
	w.cur.marks |= w.mark
	return n, err
}

var newlineBytes = []byte{'\n'}

// partBuf is a part's gzip sink. It doubles like bytes.Buffer but not past
// max, so a part near the limit does not sit in twice its size.
type partBuf struct {
	b   []byte
	max int
}

func (p *partBuf) Write(x []byte) (int, error) {
	if need := len(p.b) + len(x); need > cap(p.b) {
		c := max(2*cap(p.b), need, 512)
		if p.max > 0 {
			c = max(min(c, p.max), need)
		}
		p.b = append(make([]byte, 0, c), p.b...)
	}
	p.b = append(p.b, x...)
	return len(x), nil
}

func (w *partWriter) cut() error {
	if err := w.gz.Close(); err != nil {
		return err
	}
	w.cur.body = w.buf.b
	w.parts = append(w.parts, w.cur)
	w.cur, w.raw, w.buf = batchPart{}, 0, &partBuf{max: w.lim.gz}
	return nil
}

// finish closes the last part and returns the parts last first. The encoder
// writes what the central decision and the detectors read after the
// counters and uniques, so shipping the tail first keeps that evidence when
// later parts are lost: domain health and node state, layer 4 blocks,
// request events, edge verify, challenge loss and attempts, WAF detections,
// TLS fingerprints, layer 4 traffic, then uniques and counters.
func (w *partWriter) finish() ([]batchPart, error) {
	if err := w.cut(); err != nil {
		return nil, err
	}
	for i, j := 0, len(w.parts)-1; i < j; i, j = i+1, j-1 {
		w.parts[i], w.parts[j] = w.parts[j], w.parts[i]
	}
	return w.parts, nil
}

// errIngestTooLarge is the app's 413: it stored nothing from the body.
var errIngestTooLarge = errors.New("ingest 413")

func isTooLarge(err error) bool {
	pe, ok := err.(permanentErr)
	return ok && pe.error == errIngestTooLarge
}

// halve splits a part at its middle row into two bodies. Both keep p's marks:
// which half holds the marked rows is not tracked, so a lost half settles
// them as lost.
func halve(p batchPart) ([2]batchPart, error) {
	var out [2]batchPart
	zr, err := gzip.NewReader(bytes.NewReader(p.body))
	if err != nil {
		return out, err
	}
	br := bufio.NewReaderSize(zr, 64<<10)
	bufs := [2]*bytes.Buffer{new(bytes.Buffer), new(bytes.Buffer)}
	gz := gzip.NewWriter(bufs[0])
	i := 0
	for {
		chunk, err := br.ReadSlice('\n')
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
		out[k].body, out[k].marks = bufs[k].Bytes(), p.marks
	}
	return out, nil
}

func newShipJob(parts []batchPart, retries int, health *domainHealthLease, carry *challengeCarry) *shipJob {
	j := &shipJob{parts: parts, retries: retries, health: health, carry: carry}
	for _, p := range parts {
		j.rows += p.rows
		if p.marks&partHealth != 0 {
			j.healthParts++
		}
	}
	return j
}

// settle records that p arrived (ok) or was lost. The health lease is
// dropped by the first lost health part and released by the last arrival
// (each a no-op once the lease is settled).
func (j *shipJob) settle(p batchPart, ok bool, reason domainHealthDropReason) {
	if p.marks&partHealth != 0 {
		if !ok {
			j.health.drop(reason)
		}
		if j.healthParts--; j.healthParts == 0 {
			j.health.release()
		}
	}
	if !ok {
		j.carry.failSome(p.marks&partChallenge != 0, p.marks&partChallengeLoss != 0)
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
