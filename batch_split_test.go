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
	require.Equal(t, []int{1, 3}, rowCounts(parts), "one byte over cuts; last part first")
	require.Len(t, inflate(t, parts[1].body), 3*len(row))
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
		if i > 0 { // the first part shipped is the encoder's remainder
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
	halves, err := halve(batchPart{body: buf.Bytes(), rows: 5})
	require.NoError(t, err)
	require.Equal(t, "c\nd\ne\n", string(inflate(t, halves[0].body)), "the later half ships first")
	require.Equal(t, "a\n"+long+"\n", string(inflate(t, halves[1].body)))
	require.Equal(t, []int{3, 2}, []int{halves[0].rows, halves[1].rows})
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
		if i%5 == 0 {
			outcome, source = "issued_page", ""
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

	halves, err := halve(whole)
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
	require.Equal(t, 30, halves[0].health, "the health rows are in the later half")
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

func TestSplitFlushShipsEvidenceFirst(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	splitFlush(t, a)
	a.flushBatch(0, false)
	require.Zero(t, a.Dropped())
	require.Equal(t, splitFlushRows, f.rowsOnce(t))
	bodies := f.bodies()
	require.Greater(t, len(bodies), 4)
	require.Positive(t, bodies[0].types["domain_health"], "health and the encoder's tail ship first")
	lastEvidence, firstCounter := -1, len(bodies)
	for i, b := range bodies {
		if b.types["request_event"] > 0 || b.types["challenge_attempt"] > 0 {
			lastEvidence = i
		}
		if b.types["counter"] > 0 && i < firstCounter {
			firstCounter = i
		}
	}
	require.LessOrEqual(t, lastEvidence, firstCounter, "evidence ships before counters")
	require.Positive(t, bodies[len(bodies)-1].types["counter"])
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
	require.Equal(t, map[challengeLossKey]uint64{{ps: 9730000, minute: 29_000_000}: 1}, lossSnapshot(),
		"the lost challenge row marks its minute")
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
	f := newLimitIngest(t, 2<<10, appMaxRaw)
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
// challenge rows arrived, so nothing goes back to the loss map.
func TestLostHalfReturnsOnlyItsChallengeCarry(t *testing.T) {
	f := newLimitIngest(t, 64<<10, appMaxRaw)
	f.fits = refuseUnless("challenge_attempt")
	a := floodApp(t, f.srv.URL)
	challengeFlush(t, a, 10)
	recordWireFlood(a, 300)
	a.flushBatch(0, false)
	require.Positive(t, f.refused)
	require.Positive(t, a.Dropped())
	require.Empty(t, lossSnapshot())
}

// Planned parts: a lost part returns exactly the minutes and loss rows of
// its own rows, whichever minutes other parts delivered.
func TestLostPartReturnsExactlyItsChallengeRows(t *testing.T) {
	smallParts(t, 16<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	want := map[challengeLossKey]uint64{}
	n := 0
	f.fits = func(raw []byte) int {
		if !bytes.Contains(raw, []byte(`"_type":"challenge_`)) {
			return 0
		}
		if n++; n%2 == 0 {
			bodyLoss(t, raw, want)
			return 400
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	challengeFlush(t, a, 600)
	a.flushBatch(0, false)
	require.GreaterOrEqual(t, n, 4)
	require.NotEmpty(t, want)
	require.Equal(t, want, lossSnapshot())
}

// The 413 path ships the later half first, as planned parts do: evidence
// before counters.
func TestHalvesShipEvidenceFirst(t *testing.T) {
	f := newLimitIngest(t, 64<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	for i := 1; i <= 900; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	recordWireFlood(a, 300)
	a.flushBatch(0, false)
	require.Positive(t, f.refused)
	bodies := f.bodies()
	lastEvidence, firstCounter := -1, len(bodies)
	for i, b := range bodies {
		if b.types["request_event"] > 0 {
			lastEvidence = i
		}
		if b.types["counter"] > 0 && i < firstCounter {
			firstCounter = i
		}
	}
	require.Positive(t, bodies[0].types["request_event"])
	require.LessOrEqual(t, lastEvidence, firstCounter)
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

// A split flush ends by the deadline one body had: nothing queued behind it
// waits longer than on main.
func TestSplitFlushKeepsOneBodysDeadline(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(int, *http.Request) int {
		time.Sleep(60 * time.Millisecond)
		return 0
	}
	a := floodApp(t, f.srv.URL)
	a.client.Timeout = 150 * time.Millisecond
	splitFlush(t, a)
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	require.Greater(t, len(parts), 6, "precondition: longer than the deadline without it")
	j := newShipJob(parts, 0, health)
	start := time.Now()
	err := a.shipParts(context.Background(), context.Background(), j)
	require.Less(t, time.Since(start), 300*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Positive(t, f.rowsOnce(t))
	require.NotEmpty(t, j.parts)
	a.dropRows(j.lose(domainHealthDropDelivery), "", err)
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
	f := newLimitIngest(t, 2<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 500)
	a.flushBatch(0, false)
	require.LessOrEqual(t, f.posts, 1+2*maxHalvings)
	require.EqualValues(t, 500-f.rowsOnce(t), a.Dropped())
	require.Positive(t, a.Dropped())
}
