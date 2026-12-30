package apxstats

import (
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
)

// The WAF connector optionally exposes per-process request classification
// counts through module apx.clean_gate (no Go import between the repos).
//
// Counts are cumulative totals since the process started. Downstream keeps
// the largest total per (machine_id, since), so a lost or repeated batch
// changes nothing.

// wafGateMinutes is how often a row ships during steady state, and only when
// a total has changed.
const wafGateMinutes = 5

type wafGateCounter interface {
	CleanGateCounts() (since int64, why map[string]uint64, missed map[int]uint64, closed map[string]uint64)
}

type wafGateRow struct {
	since  int64
	tsSec  uint32
	total  uint64
	why    map[string]uint64
	missed map[int]uint64
	closed map[string]uint64
}

type wafGateReporter struct {
	once    sync.Once
	counter wafGateCounter

	mu     sync.Mutex
	minute uint32
	sent   uint64 // highest total taken for shipping (may still be in flight)
	acked  uint64 // highest total acknowledged by ingest
	lastTs uint32
}

var wafGate = &wafGateReporter{}

// take returns a row when one is due (or immediately when force is true on
// process exit) and totals have changed since the last shipped row. On process
// exit, any total not yet acknowledged by ingest is shipped even if an older
// config generation still has it in flight. nowSec is unix seconds.
func (g *wafGateReporter) take(nowSec uint32, force bool) *wafGateRow {
	g.once.Do(func() {
		if g.counter != nil {
			return
		}
		if m, err := caddy.GetModule("apx.clean_gate"); err == nil {
			g.counter, _ = m.New().(wafGateCounter)
		}
	})
	if g.counter == nil {
		return nil
	}
	minute := nowSec / 60
	g.mu.Lock()
	defer g.mu.Unlock()
	if !force && minute < g.minute+wafGateMinutes {
		return nil
	}
	var r wafGateRow
	r.since, r.why, r.missed, r.closed = g.counter.CleanGateCounts()
	total := uint64(0)
	for _, n := range r.why {
		total += n
	}
	for _, n := range r.missed {
		total += n
	}
	for _, n := range r.closed {
		total += n
	}
	if total == 0 || (!force && total == g.sent) || (force && total == g.acked) {
		if g.sent > 0 && !force {
			g.minute = minute
		}
		return nil
	}
	tsSec := nowSec
	if r.since > 0 && tsSec < uint32(r.since) {
		tsSec = uint32(r.since)
	}
	if g.lastTs > 0 && tsSec <= g.lastTs {
		tsSec = g.lastTs + 1
	}
	r.tsSec, r.total = tsSec, total
	g.minute, g.sent, g.lastTs = minute, total, tsSec
	return &r
}

// onAck records that a batch carrying cumulative total was accepted by ingest.
func (g *wafGateReporter) onAck(total uint64) {
	if total == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if total > g.acked {
		g.acked = total
	}
}

// onDrop rolls back last-sent state to the last acknowledged total if no newer
// snapshot has replaced it, so cumulative counts retry on the next flush or exit.
func (g *wafGateReporter) onDrop(total uint64) {
	if total == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sent == total {
		g.sent = g.acked
		g.minute = 0
	}
}

// encodeWafGateRow writes one `waf_gate` NDJSON line:
//
//	{"_type":"waf_gate","ts":"...","proxy_server_id":N,"machine_id":"...","since":"...",
//	 "why":{"clean":N,...},"missed":{"942190":N},"closed":{"files":N}}
func encodeWafGateRow(w io.Writer, ps uint32, machineID string, r *wafGateRow) error {
	var b strings.Builder
	b.Grow(512)
	b.WriteByte('{')
	writeString(&b, "_type", "waf_gate")
	b.WriteByte(',')
	writeString(&b, "ts", formatTsSec(r.tsSec))
	b.WriteByte(',')
	writeUint32(&b, "proxy_server_id", ps)
	b.WriteByte(',')
	writeString(&b, "machine_id", machineID)
	b.WriteByte(',')
	writeString(&b, "since", formatTsSec(uint32(r.since)))
	missed := make(map[string]uint64, len(r.missed))
	for id, n := range r.missed {
		missed[strconv.Itoa(id)] = n
	}
	for _, m := range []struct {
		name string
		of   map[string]uint64
	}{{"why", r.why}, {"missed", missed}, {"closed", r.closed}} {
		b.WriteString(`,"` + m.name + `":{`)
		for i, k := range slices.Sorted(maps.Keys(m.of)) {
			if i > 0 {
				b.WriteByte(',')
			}
			if needsJSONEscape(k) {
				b.WriteString(jsonEscape(k))
				b.WriteByte(':')
				b.WriteString(strconv.FormatUint(m.of[k], 10))
			} else {
				writeUint64(&b, k, m.of[k])
			}
		}
		b.WriteByte('}')
	}
	b.WriteString("}\n")
	_, err := w.Write([]byte(b.String()))
	return err
}
