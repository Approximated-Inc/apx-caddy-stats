package apxstats

import (
	"bytes"
	"compress/gzip"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// bodyJob wraps one encoded body as a job, marked as holding health rows
// when health is set.
func bodyJob(body []byte, rows int, health *domainHealthLease) *shipJob {
	p := batchPart{body: body, rows: rows}
	if health != nil {
		p.marks = partHealth
	}
	return newShipJob([]batchPart{p}, 0, health, nil)
}

// smallParts makes flushes split at raw bytes inflated.
func smallParts(t *testing.T, raw int) {
	t.Helper()
	old := partLimits
	partLimits = batchLimits{raw: raw, gz: 1 << 30}
	t.Cleanup(func() { partLimits = old })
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
	parts, err := encodeBatchSplit(batchParts{limits: partLimits}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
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
		w := newPartWriter(batchLimits{raw: 3 * len(row), gz: 1 << 30})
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
	w := newPartWriter(batchLimits{raw: 1 << 30, gz: lim})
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
	halves, err := halve(batchPart{body: buf.Bytes(), rows: 5, marks: partHealth})
	require.NoError(t, err)
	require.Equal(t, "a\n"+long+"\n", string(inflate(t, halves[0].body)))
	require.Equal(t, "c\nd\ne\n", string(inflate(t, halves[1].body)))
	require.Equal(t, []int{2, 3}, []int{halves[0].rows, halves[1].rows})
	require.Equal(t, partHealth, halves[1].marks)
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
	parts, _, health, carry, ok := a.drainAndEncodeCarry(false)
	require.True(t, ok)
	require.Greater(t, len(parts), 2)
	a.startShipper()
	t.Cleanup(a.tickCancel)
	t.Cleanup(a.attemptCancel)
	a.enqueueShip(newShipJob(parts, 0, health, carry))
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
	parts, _, health, carry, ok := a.drainAndEncodeCarry(false)
	require.True(t, ok)
	// Health ships first; move it last so the deadline is what loses it.
	parts = append(parts[1:], parts[0])
	first := parts[0].rows
	before := counterValue(metricRetiredShip.WithLabelValues("deadline"))
	healthDrops := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	runShutdownShipLoop(t, a, newShipJob(parts, 0, health, carry))
	delivered := f.rowsOnce(t)
	require.Equal(t, first, delivered)
	require.EqualValues(t, splitFlushRows-delivered, a.Dropped())
	require.Equal(t, before+1, counterValue(metricRetiredShip.WithLabelValues("deadline")))
	require.Equal(t, healthDrops+50, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
}

func TestSettleHalvedHealthPartDropsLeaseOnce(t *testing.T) {
	domainHealthBudgetGuard(t)
	domainHealthCredits.Add(10)
	lease := &domainHealthLease{records: 10}
	j := newShipJob([]batchPart{{rows: 4, marks: partHealth}, {rows: 6}}, 0, lease, nil)
	require.Equal(t, 1, j.healthParts)
	j.healthParts++ // halved
	before := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	j.settle(batchPart{rows: 2, marks: partHealth}, true, domainHealthDropDelivery)
	require.False(t, lease.released.Load(), "the other half is still out")
	j.settle(batchPart{rows: 2, marks: partHealth}, false, domainHealthDropDelivery)
	require.True(t, lease.released.Load())
	require.Equal(t, before+10, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
	j.parts = j.parts[1:]
	j.lose(domainHealthDropDelivery)
	require.Equal(t, before+10, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
}

// A lost part returns only the carry it held: challenge minutes for a part
// of attempts, loss rows for a part of losses.
func TestSettleReturnsOnlyTheLostPartsCarry(t *testing.T) {
	resetChallengeLoss(t)
	carry := &challengeCarry{
		minutes: []challengeLossEntry{{ps: 42, minute: 10, count: 1}},
		losses:  []challengeLossEntry{{ps: 42, minute: 5, count: 2}},
	}
	j := newShipJob([]batchPart{{rows: 1, marks: partChallengeLoss}, {rows: 1, marks: partChallenge}}, 0, nil, carry)
	j.settle(j.parts[0], true, domainHealthDropDelivery)
	j.settle(j.parts[1], false, domainHealthDropDelivery)
	require.Equal(t, map[challengeLossKey]uint64{{ps: 42, minute: 10}: 1}, lossSnapshot(), "delivered loss rows are not sent again")
	j.parts = j.parts[1:]
	j.lose(domainHealthDropDelivery)
	require.Equal(t, map[challengeLossKey]uint64{{ps: 42, minute: 10}: 1}, lossSnapshot(), "minutes go back once")
}

// A split flush is one queue entry: its parts never evict each other.
func TestSplitFlushIsOneQueueEntry(t *testing.T) {
	a := newTestApp(t, "http://not-used.invalid", "key")
	a.shipQ = newShipQueue()
	a.enqueueShip(newShipJob([]batchPart{{rows: 1}, {rows: 2}, {rows: 3}}, 0, nil, nil))
	a.enqueueShip(newShipJob([]batchPart{{rows: 4}}, 0, nil, nil))
	require.Zero(t, a.Dropped())
	a.enqueueShip(newShipJob([]batchPart{{rows: 5}}, 0, nil, nil))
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

// Both halves of a refused health part hold its lease: one lost half drops
// it, even after the other arrived.
func TestHalvedHealthPartLostHalfDropsLease(t *testing.T) {
	domainHealthBudgetGuard(t)
	f := newLimitIngest(t, 36<<10, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		if n == 3 {
			return 400
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 100)
	recordHealthKeys(a, 0, 50)
	before := counterValue(metricDomainHealthDrops.WithLabelValues("delivery"))
	a.flushBatch(0, false)
	require.Equal(t, 3, f.posts)
	require.EqualValues(t, 150-f.rowsOnce(t), a.Dropped())
	require.Equal(t, before+50, counterValue(metricDomainHealthDrops.WithLabelValues("delivery")))
}
