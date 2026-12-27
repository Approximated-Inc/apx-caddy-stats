package apxstats

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// bodyJob wraps one encoded body as a job, holding health's rows when
// health is set.
func bodyJob(body []byte, rows int, health *domainHealthLease) *shipJob {
	p := batchPart{body: body, rows: rows}
	if health != nil {
		p.health = int(health.records)
	}
	return newShipJob([]batchPart{p}, 0, health)
}

// smallParts makes flushes split at raw bytes inflated.
func smallParts(t *testing.T, raw int) {
	t.Helper()
	old := ingestLimits
	ingestLimits = batchLimits{raw: raw, gz: 1 << 30}
	t.Cleanup(func() { ingestLimits = old })
}

func inflate(t *testing.T, body []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(body))
	require.NoError(t, err)
	zr.Multistream(false)
	raw, err := io.ReadAll(zr)
	require.NoError(t, err)
	return raw
}

// randomText is n bytes that barely compress.
func randomText(rng *rand.Rand, n int) string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(64)]
	}
	return string(b)
}

// A flush under both limits is the one gzip stream it always was: the same
// bytes as one gzip.Writer fed the same rows.
func TestFlushUnderLimitsIsOneUnchangedBody(t *testing.T) {
	a := floodApp(t, "http://not-used.invalid")
	recordWireFlood(a, 2_000)
	rows, _ := a.requestEvents.drain()
	parts, err := encodeBatchSplit(batchParts{limits: ingestLimits}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
	require.NoError(t, err)
	require.Len(t, parts, 1)
	require.Equal(t, 2_000, parts[0].rows)

	var want bytes.Buffer
	gz := gzip.NewWriter(&want)
	for _, r := range rows {
		require.NoError(t, encodeRequestEventRow(gz, 42, r))
	}
	require.NoError(t, gz.Close())
	require.Equal(t, want.Bytes(), parts[0].body)
}

func TestPartWriterRawLimitExactBoundary(t *testing.T) {
	row := []byte(strings.Repeat("x", 99) + "\n")
	write := func(rows ...[]byte) []batchPart {
		w := newPartWriter(batchLimits{raw: 3 * len(row), gz: 1 << 30}, batchLimits{})
		for _, r := range rows {
			_, err := w.Write(r)
			require.NoError(t, err)
		}
		parts, err := w.finish()
		require.NoError(t, err)
		return parts
	}
	rowCounts := func(parts []batchPart) (n []int) {
		for _, p := range parts {
			n = append(n, p.rows)
		}
		return n
	}
	require.Len(t, write(row, row, row), 1, "exactly at the limit stays one part")
	parts := write(row, row, row, row)
	require.Equal(t, []int{3, 1}, rowCounts(parts), "one byte over cuts; parts in order")
	require.Len(t, inflate(t, parts[0].body), 3*len(row))
	// A row over the limit goes alone; the rows around it are not held back.
	require.Equal(t, []int{1, 5, 1}, rowCounts(write(row, bytes.Repeat(row, 5), row)))
}

// Rows that barely compress: every part stays under the gzip limit, and
// parts are not cut much smaller than they need be.
func TestPartWriterGzipLimit(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	lim := 3 << 20
	w := newPartWriter(batchLimits{raw: 1 << 30, gz: lim}, batchLimits{})
	for range 2_000 {
		_, err := io.WriteString(w, randomText(rng, 4095)+"\n")
		require.NoError(t, err)
	}
	parts, err := w.finish()
	require.NoError(t, err)
	require.Greater(t, len(parts), 2)
	total := 0
	for i, p := range parts {
		require.LessOrEqual(t, len(p.body), lim, "part %d", i)
		if i < len(parts)-1 { // the last part is the encoder's remainder
			require.Greater(t, len(p.body), lim-gzipSlack-2*4096, "part %d", i)
		}
		total += p.rows
	}
	require.Equal(t, 2_000, total)
}

func TestHalveSplitsAtTheMiddleRow(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	long := strings.Repeat("y", 200<<10) // longer than the reader's buffer
	for _, r := range []string{"a", long, "c", "d", "e"} {
		_, _ = io.WriteString(gz, r+"\n")
	}
	require.NoError(t, gz.Close())
	p := batchPart{body: buf.Bytes(), rows: 5, split: true}
	at, err := halveAt(p)
	require.NoError(t, err)
	require.Equal(t, 2, at)
	halves, err := halve(p, at)
	require.NoError(t, err)
	require.Equal(t, "a\n"+long+"\n", string(inflate(t, halves[0].body)), "the first half ships first")
	require.Equal(t, "c\nd\ne\n", string(inflate(t, halves[1].body)))
	require.Equal(t, []int{2, 3}, []int{halves[0].rows, halves[1].rows})
	require.True(t, halves[0].split && halves[1].split)
}

// The first, unsplit encode stops as soon as the body is past either limit.
func TestPartWriterAbortsPastLimits(t *testing.T) {
	row := []byte(strings.Repeat("x", 99) + "\n")
	w := newPartWriter(batchLimits{}, batchLimits{raw: 3 * len(row), gz: 1 << 30})
	for range 3 {
		_, err := w.Write(row)
		require.NoError(t, err)
	}
	_, err := w.Write(row)
	require.ErrorIs(t, err, errOverLimits)

	rng := rand.New(rand.NewSource(2))
	w = newPartWriter(batchLimits{}, batchLimits{raw: 1 << 30, gz: 2048})
	_, err = io.WriteString(w, randomText(rng, 3000)+"\n")
	require.NoError(t, err)
	_, err = w.finish()
	require.ErrorIs(t, err, errOverLimits, "a body over the gzip limit only once closed")
}

// Past max (one row larger than a part) the buffer doubles, so a huge row
// is not copied once per compressor write.
func TestPartBufDoublesPastMax(t *testing.T) {
	b := &partBuf{max: 64 << 10}
	grows, last := 0, 0
	chunk := make([]byte, 250)
	for range (4 << 20) / len(chunk) {
		_, _ = b.Write(chunk)
		if cap(b.b) != last {
			grows, last = grows+1, cap(b.b)
		}
	}
	require.Less(t, grows, 20)
}

// challengeFlush records challenge rows over two minutes, page outcomes
// among them, and two pending loss rows.
func challengeFlush(t *testing.T, a *StatsApp, n int) {
	t.Helper()
	ps := a.ProxyServerIDValue
	addChallengeLoss(ps, 28_999_990, 2)
	addChallengeLoss(ps, 28_999_991, 1)
	for i := range n {
		pinChallengeMinute(t, 29_000_000+uint32(i%2))
		outcome, source := "passed", "automatic"
		switch i % 5 {
		case 0:
			outcome = "issued_page" // a page outcome: no loss minute
		case 1:
			outcome, source = "issued_page", "" // no source: not a page outcome
		}
		a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: fmt.Sprintf("10.0.%d.%d", i/250, i%250), outcome: outcome, source: source})
	}
}

// bodyLoss reads back the loss a lost body should return: the minutes of
// its non-page challenge rows and its loss rows.
func bodyLoss(t *testing.T, raw []byte, into map[challengeLossKey]uint64) {
	t.Helper()
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var r struct {
			Type     string `json:"_type"`
			Ts       string `json:"ts"`
			PS       uint32 `json:"proxy_server_id"`
			Outcome  string `json:"outcome"`
			Source   string `json:"source"`
			Attempts uint64 `json:"attempt_count"`
			Lost     uint64 `json:"lost_count"`
		}
		require.NoError(t, json.Unmarshal(line, &r))
		ts, err := time.Parse(time.RFC3339, r.Ts)
		if err != nil {
			continue
		}
		k := challengeLossKey{ps: r.PS, minute: uint32(ts.Unix() / 60)}
		switch {
		case r.Type == "challenge_loss":
			into[k] += r.Lost
		case r.Type == "challenge_attempt" && !isChallengePageOutcome(r.Outcome, r.Source):
			into[k] += r.Attempts
		}
	}
}

// Each half of a part notes what its own rows hold, the same as the encoder
// notes for the part as a whole.
func TestHalveNotesEachHalfsOwnRows(t *testing.T) {
	domainHealthBudgetGuard(t)
	a := floodApp(t, "http://not-used.invalid")
	challengeFlush(t, a, 40)
	recordHealthKeys(a, 0, 30)
	a.Record(Key{VhostID: 1, Status: 200}, CounterDelta{})
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	t.Cleanup(func() { health.release() })
	require.Len(t, parts, 1)
	whole := parts[0]
	var read batchPart
	for _, line := range bytes.SplitAfter(inflate(t, whole.body), []byte("\n")) {
		if len(line) > 0 {
			require.NoError(t, read.note(line))
		}
	}
	require.Equal(t, 30, whole.health)
	require.Equal(t, whole.health, read.health)
	require.ElementsMatch(t, whole.minutes, read.minutes)
	require.ElementsMatch(t, whole.losses, read.losses)

	halves, err := halve(whole, whole.rows/2)
	require.NoError(t, err)
	sum := map[challengeLossKey]uint64{}
	for _, h := range halves {
		want := map[challengeLossKey]uint64{}
		bodyLoss(t, inflate(t, h.body), want)
		got := map[challengeLossKey]uint64{}
		for _, e := range append(append([]challengeLossEntry{}, h.minutes...), h.losses...) {
			got[challengeLossKey{ps: e.ps, minute: e.minute}] += e.count
			sum[challengeLossKey{ps: e.ps, minute: e.minute}] += e.count
		}
		require.Equal(t, want, got)
	}
	whole.fail()
	require.Equal(t, lossSnapshot(), sum, "the halves hold what the part held")
	require.Equal(t, 30, halves[0].health+halves[1].health)
	require.Equal(t, 30, halves[1].health, "main's order: the health rows are in the later half")
}

const splitFlushRows = 900 + 300 + 1 + 50

// splitFlush records counters, request events, a challenge row and health
// rows, enough for several parts at a 64 KiB part limit.
func splitFlush(t *testing.T, a *StatsApp) {
	t.Helper()
	smallParts(t, 64<<10)
	pinChallengeMinute(t, 29_000_000)
	for i := 1; i <= 900; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	recordWireFlood(a, 300)
	a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: "1.1.1.1", outcome: "passed", source: "automatic"})
	recordHealthKeys(a, 0, 50)
}

// A split flush ships in order: health, then what speaks for a visitor
// (challenge rows), then request events and other evidence, totals last.
func TestSplitFlushShipsPassesFirst(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	a.flushBatch(0, false)
	require.Zero(t, a.Dropped())
	require.Equal(t, splitFlushRows, f.rowsOnce(t))
	bodies := f.bodies()
	require.Greater(t, len(bodies), 4)
	require.Positive(t, bodies[0].types["domain_health"], "health ships first")
	requireShipOrder(t, bodies)
}

// requireShipOrder checks the split order across bodies: challenge rows,
// then counters and uniques, then request events, then what could speak
// against an IP (WAF detections, fingerprints, layer 4 traffic). Kinds may
// share a body; none comes after a body that held a later kind.
func requireShipOrder(t *testing.T, bodies []limitBody) {
	t.Helper()
	stage := func(kind string) int {
		switch {
		case kind == "challenge_attempt" || kind == "challenge_loss":
			return 1
		case kind == "counter" || kind == "uniques":
			return 2
		case kind == "request_event":
			return 3
		case kind == "coraza_detection" || (strings.HasPrefix(kind, "l4_") && kind != "l4_block"):
			return 4
		}
		return 0
	}
	highest := 0
	for i, b := range bodies {
		lowest, top := 5, 0
		for kind := range b.types {
			if st := stage(kind); st > 0 {
				lowest, top = min(lowest, st), max(top, st)
			}
		}
		if top == 0 {
			continue
		}
		require.GreaterOrEqual(t, lowest, highest, "body %d holds %v after a body of a later kind", i, b.types)
		highest = top
	}
}

// A 503 on a part in the middle is retried; nothing else is resent.
func TestSplitFlushRetriesOnePartInTheMiddle(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n == 3 {
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	a.flushBatch(1, false)
	require.Zero(t, a.Dropped())
	require.Equal(t, splitFlushRows, f.rowsOnce(t))
	require.Equal(t, len(f.bodies())+1, f.posts)
}

// A part that keeps failing drops the rest of its flush with it, as the
// queue drops older flushes for fresher ones, and settles what it carried.
func TestSplitFlushExhaustedPartDropsTheRest(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n >= 2 {
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	a.flushBatch(0, false)
	delivered := f.rowsOnce(t)
	require.Positive(t, delivered)
	require.EqualValues(t, splitFlushRows-delivered, a.Dropped())
	require.Equal(t, 2, f.posts)
	require.Empty(t, lossSnapshot(), "the challenge row ships in the first part, which arrived")
}

// Stop while a part is in flight: the parts left are requeued and ship
// under the shutdown deadline, each row once.
func TestSplitFlushStopHalfwayRequeuesTheRest(t *testing.T) {
	domainHealthBudgetGuard(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n == 2 {
			close(entered)
			<-release
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	a.cfg.shutdownMaxRetries = 1
	splitFlush(t, a)
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	require.Greater(t, len(parts), 2)
	a.startShipper()
	t.Cleanup(a.tickCancel)
	t.Cleanup(a.attemptCancel)
	a.enqueueShip(newShipJob(parts, 0, health))
	a.shipQ.close()
	<-entered
	a.tickCancel()
	a.beginShutdownShipping()
	a.finalQueued()
	close(release)
	select {
	case <-a.shipDone:
	case <-time.After(10 * time.Second):
		t.Fatal("shipper did not finish")
	}
	require.Zero(t, a.Dropped())
	require.Equal(t, splitFlushRows, f.rowsOnce(t))
	require.Equal(t, len(parts)+1, f.posts)
	require.True(t, health.released.Load())
	require.Empty(t, lossSnapshot())
}

// The shutdown deadline ends a split flush halfway: what shipped stays, the
// rest is dropped and counted once, with its health lease.
func TestSplitFlushDeadlineDropsTheRest(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, r *http.Request) int {
		if n == 2 {
			<-r.Context().Done()
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	a.cfg.shutdownDeadline = 300 * time.Millisecond
	splitFlush(t, a)
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	// Health ships first; move it last so the deadline is what loses it.
	parts = append(parts[1:], parts[0])
	first := parts[0].rows
	before := counterValue(metricRetiredShip.WithLabelValues("deadline"))
	healthDrops := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	runShutdownShipLoop(t, a, newShipJob(parts, 0, health))
	delivered := f.rowsOnce(t)
	require.Equal(t, first, delivered)
	require.EqualValues(t, splitFlushRows-delivered, a.Dropped())
	require.Equal(t, before+1, counterValue(metricRetiredShip.WithLabelValues("deadline")))
	require.Equal(t, healthDrops+50, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
}

func TestSettleHealthByItsRows(t *testing.T) {
	domainHealthBudgetGuard(t)
	domainHealthCredits.Add(10)
	lease := &domainHealthLease{records: 10}
	j := newShipJob([]batchPart{{rows: 5, health: 5}, {rows: 6}, {rows: 5, health: 5}}, 0, lease)
	before := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	j.settle(j.parts[1], false, domainHealthDropDelivery)
	require.False(t, lease.released.Load(), "a lost part without health rows leaves the lease")
	j.settle(j.parts[0], false, domainHealthDropDelivery)
	require.False(t, lease.released.Load(), "credits stay held while health rows are out")
	require.Equal(t, int64(10), domainHealthCredits.Load())
	j.settle(j.parts[2], true, domainHealthDropDelivery)
	require.True(t, lease.released.Load())
	require.Zero(t, domainHealthCredits.Load())
	require.Equal(t, before+5, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")), "only the lost rows count")
}

// A split flush is one queue entry: its parts never evict each other.
func TestSplitFlushIsOneQueueEntry(t *testing.T) {
	a := newTestApp(t, "http://not-used.invalid", "key")
	a.shipQ = newShipQueue()
	a.enqueueShip(newShipJob([]batchPart{{rows: 1}, {rows: 2}, {rows: 3}}, 0, nil))
	a.enqueueShip(newShipJob([]batchPart{{rows: 4}}, 0, nil))
	require.Zero(t, a.Dropped())
	a.enqueueShip(newShipJob([]batchPart{{rows: 5}}, 0, nil))
	require.EqualValues(t, 6, a.Dropped(), "the oldest flush goes whole")
}

func TestTooLargeSingleRowIsCounted(t *testing.T) {
	f := newLimitIngest(t, 1<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	rng := rand.New(rand.NewSource(3))
	a.RecordRequestEvent(floodRow(1, 1, rng, randomText(rng, 4<<10)))
	before := counterValue(metricTooLargeRows)
	a.flushBatch(0, false)
	require.EqualValues(t, 1, a.Dropped())
	require.Equal(t, before+1, counterValue(metricTooLargeRows))
	require.Equal(t, 1, f.posts, "one row is not halved")
}

// refuseUnless answers 400 to bodies that fit but hold no row of kind.
func refuseUnless(kind string) func([]byte) int {
	return func(raw []byte) int {
		if bytes.Contains(raw, []byte(`"_type":"`+kind+`"`)) {
			return 0
		}
		return 400
	}
}

// Halves of a refused body settle by their own rows: a lost half without
// health rows keeps the health lease for the half that holds them.
func TestLostHalfWithoutHealthKeepsTheLease(t *testing.T) {
	domainHealthBudgetGuard(t)
	smallParts(t, 64<<10)
	f := newLimitIngest(t, 1<<10, appMaxRaw)
	f.fits = refuseUnless("domain_health")
	a := floodApp(t, f.srv.URL)
	for i := 1; i <= 900; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	recordHealthKeys(a, 0, 50)
	before := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	a.flushBatch(0, false)
	require.Positive(t, f.refused)
	delivered := 0
	for _, b := range f.bodies() {
		delivered += b.types["domain_health"]
	}
	require.Equal(t, 50, delivered)
	require.Equal(t, before, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
	require.Zero(t, domainHealthCredits.Load())
}

// A lost half returns only its own challenge carry: the half holding the
// challenge rows arrived first, so nothing goes back to the loss map.
func TestLostHalfReturnsOnlyItsChallengeCarry(t *testing.T) {
	smallParts(t, 256<<10)
	f := newLimitIngest(t, 32<<10, appMaxRaw)
	f.fits = refuseUnless("challenge_attempt")
	a := floodApp(t, f.srv.URL)
	challengeFlush(t, a, 10)
	recordWireFlood(a, 300)
	a.flushBatch(0, false)
	require.Positive(t, f.refused)
	require.Positive(t, a.Dropped())
	require.Empty(t, lossSnapshot())
}

// A lost flush returns its loss rows and one loss per attempt of each
// minute, page outcomes left out, whether it was lost whole or in halves.
func TestLostFlushChallengeCarryLeavesPageOutcomesOut(t *testing.T) {
	want := map[challengeLossKey]uint64{}
	for m, n := range map[uint32]uint64{28_999_990: 2, 28_999_991: 1, 29_000_000: 4, 29_000_001: 4} {
		want[challengeLossKey{ps: 9730000, minute: m}] = n
	}
	for name, first := range map[string]int{"whole": 400, "halved": 413} {
		t.Run(name, func(t *testing.T) {
			smallParts(t, 1<<10)
			f := newLimitIngest(t, appMaxBody, appMaxRaw)
			f.status = func(n int, _ *http.Request) int {
				if n == 1 {
					return first
				}
				return 400
			}
			a := floodApp(t, f.srv.URL)
			challengeFlush(t, a, 10)
			a.flushBatch(0, false)
			require.Equal(t, first == 413, f.posts > 1, "a 413 halves, a 400 drops the rest")
			require.Equal(t, want, lossSnapshot())
		})
	}
}

// A lost part returns exactly the minutes and loss rows of its own rows
// and of the parts after it, which go with it; what arrived returns none.
func TestLostPartReturnsExactlyItsChallengeRows(t *testing.T) {
	smallParts(t, 16<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	arrived := map[challengeLossKey]uint64{}
	n := 0
	f.fits = func(raw []byte) int {
		if !bytes.Contains(raw, []byte(`"_type":"challenge_`)) {
			return 0
		}
		if n++; n == 2 {
			return 400
		}
		bodyLoss(t, raw, arrived)
		return 0
	}
	a := floodApp(t, f.srv.URL)
	challengeFlush(t, a, 600)
	a.flushBatch(0, false)
	require.Equal(t, 2, n, "nothing is sent after the lost part")
	want := map[challengeLossKey]uint64{}
	for m, c := range map[uint32]uint64{28_999_990: 2, 28_999_991: 1, 29_000_000: 240, 29_000_001: 240} {
		k := challengeLossKey{ps: 9730000, minute: m}
		if c > arrived[k] {
			want[k] = c - arrived[k]
		}
	}
	require.NotEmpty(t, arrived)
	require.Equal(t, want, lossSnapshot())
}

// Halves after a 413 keep the ship order and never cut an IP that fits.
func TestHalvesKeepTheShipOrder(t *testing.T) {
	smallParts(t, 256<<10)
	f := newLimitIngest(t, 24<<10, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	for i := 1; i <= 900; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	challengeFlush(t, a, 300)
	rng := rand.New(rand.NewSource(4))
	for _, r := range ipRows(rng, 60, 5, 200) {
		a.RecordRequestEvent(r)
	}
	a.flushBatch(0, false)
	require.Positive(t, f.refused)
	require.Zero(t, a.Dropped())
	requireShipOrder(t, f.bodies())
	for ip, in := range eventsByIP(t, f.raws()) {
		require.Len(t, in, 1, "ip %s is in more than one body", ip)
	}
}

// The parts of a flush share one retry budget: a part that used the
// retries leaves none for the next.
func TestSplitFlushSharesOneRetryBudget(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n%2 == 1 {
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	a.flushBatch(2, false)
	require.Equal(t, 5, f.posts, "two parts with a retry each, then the third has none")
	require.EqualValues(t, splitFlushRows-f.rowsOnce(t), a.Dropped())
	require.Positive(t, a.Dropped())
}

// A split flush starts no part or retry past the time one body had on
// main, and never cuts a POST under way: the part the ingest took while
// the time ran out is settled as shipped, not kept to send again.
func TestSplitFlushKeepsOneBodysTime(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.stored = func(int) { time.Sleep(120 * time.Millisecond) }
	a := floodApp(t, f.srv.URL)
	a.client.Timeout = 150 * time.Millisecond
	splitFlush(t, a)
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	require.Greater(t, len(parts), 6, "precondition: longer than one body's time")
	j := newShipJob(parts, 1, health)
	budget := a.flushBudget(1)
	start := time.Now()
	err := a.shipParts(context.Background(), context.Background(), j)
	took := time.Since(start)
	require.ErrorIs(t, err, errFlushBudget)
	require.Greater(t, took, budget, "precondition: the last POST ran past the time")
	require.Less(t, took, budget+a.client.Timeout)
	require.NotEmpty(t, j.parts)
	require.Equal(t, splitFlushRows, f.rowsOnce(t)+j.rows, "no row both stored and still held")
	a.dropRows(j.lose(domainHealthDropDelivery), "", err)
}

// Stop during a split flush never resends a part the ingest already took:
// the flush's time ends by not starting the next part, never by cutting
// the one under way, and Stop ships the rest.
func TestStopDuringSplitFlushNeverResendsAStoredPart(t *testing.T) {
	domainHealthBudgetGuard(t)
	smallParts(t, 600)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	entered := make(chan struct{})
	f.stored = func(n int) {
		switch n {
		case 1:
			time.Sleep(200 * time.Millisecond)
		case 2:
			close(entered)
			time.Sleep(200 * time.Millisecond)
		}
	}
	a := newTestApp(t, f.srv.URL, "key")
	realisticShutdownConfig(a)
	defer finishShipper(t, a)
	a.cfg.flushInterval = 20 * time.Millisecond
	a.cfg.maxRetries = 0
	a.client.Timeout = 300 * time.Millisecond
	for i := 1; i <= 16; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	require.NoError(t, a.Start())
	<-entered
	time.Sleep(50 * time.Millisecond)
	stopWithin(t, a, 5*time.Second)
	require.Greater(t, f.posts, 2, "precondition: the flush was split")
	require.Equal(t, 16, f.rowsOnce(t))
	require.Zero(t, a.Dropped())
}

// The first encode refuses a body one byte over the gzip limit and keeps
// one exactly at it.
func TestFirstEncodeGzipLimitIsExact(t *testing.T) {
	a := floodApp(t, "http://not-used.invalid")
	recordWireFlood(a, 3_000)
	rows, _ := a.requestEvents.drain()
	one, err := encodeBatchWith(batchParts{}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
	require.NoError(t, err)
	at := func(lim int) []batchPart {
		parts, err := encodeBatchSplit(batchParts{limits: batchLimits{raw: 1 << 30, gz: lim}}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
		require.NoError(t, err)
		return parts
	}
	parts := at(len(one))
	require.Len(t, parts, 1)
	require.Equal(t, one, parts[0].body)
	require.Greater(t, len(at(len(one)-1)), 1)
}

// The first encode never grows its buffer past the gzip limit: a body that
// will not fit is refused, not doubled and then thrown away.
func TestFirstEncodeNeverGrowsPastTheLimit(t *testing.T) {
	rng := rand.New(rand.NewSource(8))
	w := newPartWriter(batchLimits{}, batchLimits{raw: 1 << 30, gz: 300 << 10})
	var err error
	for err == nil {
		_, err = w.Write([]byte(randomText(rng, 4000) + "\n"))
	}
	require.ErrorIs(t, err, errOverLimits)
	require.LessOrEqual(t, cap(w.buf.b), 300<<10)
}

// A job holding no health rows has nothing to lose: its lease is released.
func TestJobWithoutHealthRowsReleasesItsLease(t *testing.T) {
	domainHealthBudgetGuard(t)
	domainHealthCredits.Add(3)
	lease := &domainHealthLease{records: 3}
	newShipJob([]batchPart{{rows: 2}}, 0, lease)
	require.True(t, lease.released.Load())
	require.Zero(t, domainHealthCredits.Load())
}

// eventsByIP maps each IP to its request events' machine_seq per part.
func eventsByIP(t *testing.T, bodies [][]byte) map[string]map[int][]int64 {
	t.Helper()
	out := map[string]map[int][]int64{}
	for i, raw := range bodies {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var r struct {
				Type string `json:"_type"`
				IP   string `json:"client_ip"`
				Seq  int64  `json:"machine_seq"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			if r.Type != "request_event" {
				continue
			}
			if out[r.IP] == nil {
				out[r.IP] = map[int][]int64{}
			}
			out[r.IP][i] = append(out[r.IP][i], r.Seq)
		}
	}
	return out
}

// requireCutByTime checks each part holds a run of the IP's events in
// record order, and the runs do not overlap.
func requireCutByTime(t *testing.T, in map[int][]int64) {
	t.Helper()
	var runs [][2]int64
	for _, seqs := range in {
		require.IsIncreasing(t, seqs)
		runs = append(runs, [2]int64{seqs[0], seqs[len(seqs)-1]})
	}
	sort.Slice(runs, func(a, b int) bool { return runs[a][0] < runs[b][0] })
	for i := 1; i < len(runs); i++ {
		require.Greater(t, runs[i][0], runs[i-1][1])
	}
}

// splitBodies encodes rows as a split flush and returns the parts inflated,
// in ship order, checking each fits the limits.
func splitBodies(t *testing.T, lim batchLimits, rows []requestEventRow) [][]byte {
	t.Helper()
	parts, err := encodeBatchSplit(batchParts{limits: lim}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
	require.NoError(t, err)
	var out [][]byte
	for _, p := range parts {
		require.LessOrEqual(t, len(p.body), lim.gz)
		raw := inflate(t, p.body)
		require.LessOrEqual(t, len(raw), lim.raw)
		out = append(out, raw)
	}
	return out
}

func ipRows(rng *rand.Rand, ips, perIP, ua int) []requestEventRow {
	var rows []requestEventRow
	for i := 0; i < ips*perIP; i++ {
		r := floodRow(i+1, ips*perIP, rng, randomText(rng, ua))
		r.ClientIP = fmt.Sprintf("10.1.%d.%d", (i%ips)/250, (i%ips)%250)
		rows = append(rows, r)
	}
	return rows
}

// A split flush puts all of one IP's request events in one part, in record
// order.
func TestSplitKeepsEachIPInOnePart(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	rows := ipRows(rng, 300, 6, 200)
	lim := batchLimits{raw: 64 << 10, gz: 1 << 30}
	bodies := splitBodies(t, lim, rows)
	require.Greater(t, len(bodies), 4)
	byIP := eventsByIP(t, bodies)
	require.Len(t, byIP, 300)
	for ip, in := range byIP {
		require.Len(t, in, 1, "ip %s is in more than one part", ip)
		requireCutByTime(t, in)
	}
}

// An IP too large for a part is cut by time, every part still fits, and
// the other IPs each stay in one part: one busy IP whose events fit the
// group buffer, and one whose events are measured.
func TestBusyIPIsCutByTime(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	rows := ipRows(rng, 50, 4, 200)
	busy := map[string]int{"203.0.113.9": 300, "203.0.113.10": 900}
	seq := 1_000
	for ip, n := range busy {
		for range n {
			r := floodRow(seq, 2_000, rng, randomText(rng, 200))
			r.ClientIP = ip
			rows = append(rows, r)
			seq++
		}
	}
	lim := batchLimits{raw: 64 << 10, gz: 1 << 30}
	bodies := splitBodies(t, lim, rows)
	byIP := eventsByIP(t, bodies)
	for ip, in := range byIP {
		if _, ok := busy[ip]; ok {
			require.Greater(t, len(in), 1, "ip %s", ip)
			requireCutByTime(t, in)
			continue
		}
		require.Len(t, in, 1, "ip %s is in more than one part", ip)
	}
}

// IP groups larger than the group buffer are measured: one that fits a
// part starts a part of its own if it must, and one that does not is cut.
func TestLargeIPGroupsAreMeasured(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	rows := ipRows(rng, 20, 3, 200)
	sizes := map[string]int{"203.0.113.1": 1_200, "203.0.113.2": 1_200, "203.0.113.3": 2_600}
	seq := 1_000
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		for range sizes[ip] {
			r := floodRow(seq, 6_000, rng, randomText(rng, 200))
			r.ClientIP = ip
			rows = append(rows, r)
			seq++
		}
	}
	lim := batchLimits{raw: 1 << 20, gz: 1 << 30}
	byIP := eventsByIP(t, splitBodies(t, lim, rows))
	require.Len(t, byIP["203.0.113.1"], 1)
	require.Len(t, byIP["203.0.113.2"], 1)
	require.Greater(t, len(byIP["203.0.113.3"]), 1)
	requireCutByTime(t, byIP["203.0.113.3"])
}

// A split flush keeps each IP in one part under a tight gzip limit too,
// where flate's lag moves a part's size during a group.
func TestSplitKeepsEachIPInOnePartUnderTheGzipLimit(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	rows := ipRows(rng, 400, 6, 1500)
	for seed := range 6 {
		lim := batchLimits{raw: 1 << 30, gz: gzipSlack + (300+seed*37)<<10}
		bodies := splitBodies(t, lim, rows)
		require.Greater(t, len(bodies), 4)
		for ip, in := range eventsByIP(t, bodies) {
			require.Len(t, in, 1, "gzip limit %d: ip %s is in more than one part", lim.gz, ip)
		}
	}
}

// Rows written while a group is held stay in the part, past the cut.
func TestHeldGroupIsNeverCut(t *testing.T) {
	w := newPartWriter(batchLimits{raw: 100, gz: 1 << 30}, batchLimits{})
	_, err := w.Write([]byte("a\n"))
	require.NoError(t, err)
	w.hold = true
	for range 3 {
		_, err = w.Write([]byte(strings.Repeat("b", 60) + "\n"))
		require.NoError(t, err)
	}
	w.hold = false
	_, err = w.Write([]byte("c\n"))
	require.NoError(t, err)
	parts, err := w.finish()
	require.NoError(t, err)
	require.Len(t, parts, 2)
	require.Equal(t, 4, parts[0].rows, "the held group stays in the first part")
}

// Parts waiting to ship are charged to the memory governor until settled.
func TestHeldPartsAreChargedToTheGovernor(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	require.NotNil(t, a.memGov)
	base := a.memGov.heldBytes.Load()
	var second atomic.Int64
	f.stored = func(n int) {
		if n == 2 {
			second.Store(a.memGov.heldBytes.Load())
		}
	}
	// The second body sits in a buffer four times its size: what it holds
	// is charged, not what it sends.
	small := gzipRows(t, "bb")
	held := append(make([]byte, 0, 4*len(small)), small...)
	j := a.newAppShipJob([]batchPart{{body: gzipRows(t, "a"), rows: 1}, {body: held, rows: 1}}, 0, nil)
	last := int64(cap(held))
	require.Equal(t, base+int64(cap(j.parts[0].body))+last, a.memGov.heldBytes.Load())
	require.NoError(t, a.shipParts(context.Background(), context.Background(), j))
	require.Equal(t, base+last, second.Load(), "a shipped part is no longer charged")
	require.Equal(t, base, a.memGov.heldBytes.Load())

	j = a.newAppShipJob([]batchPart{{body: gzipRows(t, "c"), rows: 1}}, 0, nil)
	require.Greater(t, a.memGov.heldBytes.Load(), base)
	j.lose(domainHealthDropDelivery)
	require.Equal(t, base, a.memGov.heldBytes.Load())
}

func gzipRows(t *testing.T, rows ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	for _, r := range rows {
		_, err := io.WriteString(gz, `{"_type":"counter","v":"`+r+`"}`+"\n")
		require.NoError(t, err)
	}
	require.NoError(t, gz.Close())
	return b.Bytes()
}

// A shutdown flush with one refused part counts one outcome.
func TestShutdownSplitFlushCountsOneOutcome(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n == 2 {
			return 400
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	okBefore := counterValue(metricRetiredShip.WithLabelValues("ok"))
	permBefore := counterValue(metricRetiredShip.WithLabelValues("permanent"))
	runShutdownShipLoop(t, a, newShipJob(parts, 0, health))
	require.Equal(t, okBefore, counterValue(metricRetiredShip.WithLabelValues("ok")))
	require.Equal(t, permBefore+1, counterValue(metricRetiredShip.WithLabelValues("permanent")))
}

// An ingest that refuses every body as too large ends after maxHalvings.
func TestPersistent413IsBounded(t *testing.T) {
	smallParts(t, 16<<10)
	f := newLimitIngest(t, 2<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 500)
	a.flushBatch(0, false)
	require.LessOrEqual(t, f.posts-len(f.bodies()), 1+2*maxHalvings, "refused POSTs")
	require.EqualValues(t, 500-f.rowsOnce(t), a.Dropped())
	require.Positive(t, a.Dropped())
}
