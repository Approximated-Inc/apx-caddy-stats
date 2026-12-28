package apxstats

import (
	"io"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
)

// arrivedRows is what an ingest received, per client IP: request ids,
// solved passes, challenge answers, pages shown, and rows that could speak
// against the IP (failed challenges and WAF detections).
type arrivedRows struct {
	events  map[string]map[string]int // ip -> request id -> times received
	passes  map[string]bool
	answers map[string]map[string]bool // ip -> non-page outcome
	pages   map[string]int
	against map[string]int
	rows    map[string]int // every row, with how often it arrived
}

func readArrived(t *testing.T, raws [][]byte) arrivedRows {
	t.Helper()
	got := arrivedRows{events: map[string]map[string]int{}, passes: map[string]bool{}, answers: map[string]map[string]bool{}, pages: map[string]int{}, against: map[string]int{}, rows: map[string]int{}}
	for _, raw := range raws {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			got.rows[string(line)]++
			var r struct {
				Type      string `json:"_type"`
				ClientIP  string `json:"client_ip"`
				IP        string `json:"ip"`
				RequestID string `json:"request_id"`
				Outcome   string `json:"outcome"`
				Source    string `json:"source"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			switch r.Type {
			case "request_event":
				if got.events[r.ClientIP] == nil {
					got.events[r.ClientIP] = map[string]int{}
				}
				got.events[r.ClientIP][r.RequestID]++
			case "challenge_attempt":
				switch {
				case isChallengePageOutcome(r.Outcome, r.Source):
					got.pages[r.IP]++
					continue
				case strings.HasPrefix(r.Outcome, "passed"):
					got.passes[r.IP] = true
				default:
					got.against[r.IP]++
				}
				if got.answers[r.IP] == nil {
					got.answers[r.IP] = map[string]bool{}
				}
				got.answers[r.IP][r.Outcome] = true
			case "coraza_detection":
				got.against[r.ClientIP]++
			}
		}
	}
	return got
}

// requireNoIPLooksWorse checks the rule: an IP with any request event,
// failed challenge or detection delivered has its solved pass delivered; one
// with any request event delivered has all of them; one with a page shown
// delivered has every answer it gave delivered (an answer erases a page).
func requireNoIPLooksWorse(t *testing.T, events map[string]map[string]bool, passes map[string]bool, answers map[string]map[string]bool, got arrivedRows) {
	t.Helper()
	for ip, want := range answers {
		if got.pages[ip] > 0 {
			for outcome := range want {
				require.True(t, got.answers[ip][outcome], "ip %q: a page arrived without its %s", ip, outcome)
			}
		}
	}
	for ip, want := range events {
		if ip == "" {
			continue // no IP: no reader judges these rows by visitor
		}
		in := got.events[ip]
		if len(in) == 0 && got.against[ip] == 0 {
			continue // lost whole, or never seen: fine
		}
		if passes[ip] {
			require.True(t, got.passes[ip], "ip %q: evidence arrived without its pass", ip)
		}
		if len(in) > 0 {
			require.Len(t, in, len(want), "ip %q: some of its request events arrived without the rest", ip)
			for id := range in {
				require.True(t, want[id], "ip %q: unknown request %s", ip, id)
			}
		}
	}
}

// Random mixed flushes against an ingest that refuses, times out, answers
// 413 and is cut short by a stop: whatever is lost, no IP arrives looking
// worse than it is, and no row is lost without being counted.
func TestNoIPLooksWorseThanItIs(t *testing.T) {
	var seen noWorseStats
	for seed := int64(1); seed <= 80; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { seen.add(noWorseRun(t, seed)) })
	}
	// The faults the rule is checked against all happened.
	require.Positive(t, seen.halved, "no part was halved after a 413")
	require.Positive(t, seen.partial, "no flush was partly lost")
	require.Positive(t, seen.whole, "no flush arrived whole")
	require.Positive(t, seen.stopped, "no flush was cut short by a stop")
}

type noWorseStats struct{ halved, partial, whole, stopped int }

func (s *noWorseStats) add(o noWorseStats) {
	s.halved += o.halved
	s.partial += o.partial
	s.whole += o.whole
	s.stopped += o.stopped
}

func noWorseRun(t *testing.T, seed int64) (st noWorseStats) {
	rng := rand.New(rand.NewSource(seed))
	smallParts(t, 10<<10+rng.Intn(54<<10))
	// The fake's gzip limit is under most parts but over any one IP's rows:
	// it refuses with 413, and a halved part never needs cutting an IP.
	f := newLimitIngest(t, 10<<10+rng.Intn(40<<10), appMaxRaw)
	f.keep = true
	var mu sync.Mutex
	faults := rand.New(rand.NewSource(seed * 7919))
	refuse, transient, slow := faults.Float64()*0.15, faults.Float64()*0.3, faults.Float64()*0.15
	f.status = func(int, *http.Request) int {
		mu.Lock()
		defer mu.Unlock()
		switch x := faults.Float64(); {
		case x < refuse/2:
			return 400
		case x < refuse:
			return 429
		case x < refuse+transient:
			return 503
		}
		return 0
	}
	late := map[int]bool{}
	f.stored = func(n int) {
		mu.Lock()
		x := faults.Float64()
		if x < slow {
			late[n] = true
		}
		mu.Unlock()
		if x < slow {
			time.Sleep(60 * time.Millisecond) // past the client timeout: stored, then retried
		}
	}
	a := floodApp(t, f.srv.URL)
	a.client.Timeout = 40 * time.Millisecond

	events, passes, answers := map[string]map[string]bool{}, map[string]bool{}, map[string]map[string]bool{}
	answer := func(ip, outcome string) {
		a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: ip, outcome: outcome, source: "automatic"})
		if answers[ip] == nil {
			answers[ip] = map[string]bool{}
		}
		answers[ip][outcome] = true
	}
	seq := 0
	for i := range 20 + rng.Intn(130) {
		ip := fmt.Sprintf("10.9.%d.%d", i/250, i%250)
		switch i % 17 {
		case 3:
			ip = fmt.Sprintf("2001:db8::%x", i)
		case 5:
			ip = "" // no client IP: kept as one group, nothing lost
		}
		if events[ip] == nil {
			events[ip] = map[string]bool{}
		}
		for range 1 + rng.Intn(9) {
			seq++
			r := floodRow(seq, 2_000, rng, randomText(rng, 40+rng.Intn(300)))
			r.ClientIP = ip
			r.Status = []uint16{200, 404}[rng.Intn(2)]
			a.RecordRequestEvent(r)
			events[ip][r.RequestID] = true
		}
		if ip != "" && rng.Intn(3) == 0 {
			answer(ip, []string{"passed", "passed_recently", "passed_fallback"}[rng.Intn(3)])
			passes[ip] = true
		}
		if ip != "" && rng.Intn(4) == 0 {
			answer(ip, []string{"failed", "failed_render_pixel"}[rng.Intn(2)])
		}
		if ip != "" && rng.Intn(3) == 0 {
			a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: ip, outcome: "issued_document", source: "automatic"})
		}
		if ip != "" && rng.Intn(4) == 0 {
			a.RecordCorazaDetection(corazaDetection{TsUnixSec: uint32(floodTsMs / 1000), VhostID: 3, RuleID: 942100, Severity: "CRITICAL", TxID: fmt.Sprint(seq), ClientIP: ip})
		}
	}
	for v := range 50 + rng.Intn(400) {
		a.Record(Key{VhostID: uint32(v + 1), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}

	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	j := newShipJob(parts, rng.Intn(3), health)
	total := j.rows
	// A stop at a random moment: the tick's wait ends, the parts left ship
	// under the shutdown budget, as shipLoop does.
	wait, cancel := context.WithTimeout(context.Background(), time.Duration(rng.Intn(400))*time.Millisecond)
	halvedBefore := counterValue(metricSplitBodies)
	err := a.shipParts(context.Background(), wait, j)
	cancel()
	if err != nil && !isPermanent(err) && len(j.parts) > 0 {
		st.stopped++
		j.retries = 3
		err = a.shipParts(context.Background(), context.Background(), j)
	}
	if err != nil {
		a.dropRows(j.lose(domainHealthDropDelivery), "", err)
	}

	f.srv.Close() // waits for late answers still running
	mu.Lock()
	defer mu.Unlock()
	got := readArrived(t, f.raws())
	requireNoIPLooksWorse(t, events, passes, answers, got)
	// Every row recorded arrived or was counted as dropped, exactly. A row
	// may arrive twice, or arrive and be counted as dropped, only if a body
	// holding it was stored and then answered past the client timeout (as
	// on main, the plugin cannot tell that body was stored).
	lateRows := map[string]bool{}
	for _, b := range f.bodies() {
		if late[b.post] {
			for _, line := range bytes.Split(bytes.TrimSpace(b.body), []byte("\n")) {
				lateRows[string(line)] = true
			}
		}
	}
	for row, n := range got.rows {
		if n > 1 {
			require.True(t, lateRows[row], "a row arrived %d times without a late answer: %s", n, row)
		}
	}
	require.LessOrEqual(t, len(got.rows), total)
	never := uint64(total - len(got.rows))
	require.GreaterOrEqual(t, a.Dropped(), never, "a row lost without being counted")
	require.LessOrEqual(t, a.Dropped()-never, uint64(len(lateRows)), "a row counted as dropped that arrived")
	if len(late) == 0 {
		require.Equal(t, never, a.Dropped())
	}
	if counterValue(metricSplitBodies) > halvedBefore {
		st.halved++
	}
	switch {
	case a.Dropped() == 0:
		st.whole++
	case len(got.rows) > 0:
		st.partial++
	}
	return st
}

// A production-size flood of compressible events: one IP with 38,500
// successes and 8,000 errors (about 34 MiB inflated, under 2 MiB gzipped)
// fits one body, so it arrives in one.
func TestCompressibleBusyIPShipsInOneBody(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	a.logger = zaptest.NewLogger(t, zaptest.Level(zap.WarnLevel)) // says why a delivery failed
	rng := rand.New(rand.NewSource(11))
	ua := string(bytes.Repeat([]byte("a"), 260))
	for i := 1; i <= 93_000; i++ {
		r := floodRow(i, 93_000, rng, ua)
		switch {
		case i <= 38_500:
			r.ClientIP, r.Status = "198.51.100.7", 200
		case i <= 46_500:
			r.ClientIP = "198.51.100.7"
		default:
			r.ClientIP = fmt.Sprintf("10.%d.%d.%d", i%7, (i/7)%250, i%250)
		}
		a.RecordRequestEvent(r)
	}
	a.flushBatch(0, false)
	requireDelivered(t, a, f, 93_000)
	require.Greater(t, len(f.bodies()), 1, "precondition: past the inflated limit")
	byIP := eventsByIP(t, f.raws())
	require.Len(t, byIP["198.51.100.7"], 1)
	for ip, in := range byIP {
		require.Len(t, in, 1, "ip %s", ip)
	}
}

// A production-size flood of hard-to-compress events (41,000 rows, two IPs
// of about 8 MiB gzipped each): each IP fits one body, so it arrives in one.
func TestWireFloodShipsEachIPInOneBody(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 41_000)
	a.flushBatch(0, false)
	requireDelivered(t, a, f, 41_000)
	require.Greater(t, len(f.bodies()), 1, "precondition: past the gzip limit")
	for ip, in := range eventsByIP(t, f.raws()) {
		require.Len(t, in, 1, "ip %s", ip)
	}
}

// A production-size flood with one IP's 50 errors and its solved challenge:
// the pass ships in the first body, and once a body is refused nothing
// after it is sent, so the errors never arrive without the pass.
func TestSolvedPassShipsBeforeTheErrors(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	f.status = func(n int, _ *http.Request) int {
		if n == 2 {
			return 400
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	recordEvidenceFlood(a, 92_000)
	rng := rand.New(rand.NewSource(12))
	events := map[string]bool{}
	for i := range 50 {
		r := floodRow(100_000+i, 100_050, rng, "curl/8.0")
		r.ClientIP = "203.0.113.50"
		a.RecordRequestEvent(r)
		events[r.RequestID] = true
	}
	a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: "203.0.113.50", outcome: "passed", source: "automatic"})
	a.flushBatch(0, false)
	require.Equal(t, 2, f.posts, "nothing is sent after the refused body")
	bodies := f.bodies()
	require.Len(t, bodies, 1)
	require.Equal(t, 1, bodies[0].types["challenge_attempt"], "the pass ships first")
	got := readArrived(t, f.raws())
	requireNoIPLooksWorse(t, map[string]map[string]bool{"203.0.113.50": events}, map[string]bool{"203.0.113.50": true}, nil, got)
	require.EqualValues(t, 92_051-bodies[0].rows, a.Dropped(), "the refused body and the rest are counted")
}

// Under a gzip limit: an IP of compressible rows larger than the room left
// in a part starts a part of its own and stays whole; an IP whose rows do
// not compress into one part is cut, by time, every part within the limit.
func TestIPIsCutOnlyWhenNoPartHoldsIt(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	var rows []requestEventRow
	seq := 0
	add := func(ip string, n int, ua func() string) {
		for range n {
			seq++
			r := floodRow(seq, 10_000, rng, ua())
			r.ClientIP = ip
			rows = append(rows, r)
		}
	}
	fixed := func() string { return "fixed-agent" }
	add("10.0.0.1", 300, func() string { return randomText(rng, 600) })
	add("10.0.0.2", 2_500, fixed) // about 1.5 MiB inflated, well under 300 KiB gzipped
	add("10.0.0.3", 1_500, func() string { return randomText(rng, 1500) }) // over 1 MiB gzipped
	lim := batchLimits{raw: 64 << 20, gz: gzipSlack + 300<<10}
	byIP := eventsByIP(t, splitBodies(t, lim, rows))
	require.Len(t, byIP["10.0.0.1"], 1)
	require.Len(t, byIP["10.0.0.2"], 1, "it fits a part by both limits")
	require.Greater(t, len(byIP["10.0.0.3"]), 1)
	requireCutByTime(t, byIP["10.0.0.3"])
}

// Rows without a client IP are one group like any other: all arrive.
func TestEventsWithoutClientIPAllArrive(t *testing.T) {
	rng := rand.New(rand.NewSource(14))
	rows := ipRows(rng, 40, 5, 200)
	for i := range 300 {
		r := floodRow(5_000+i, 6_000, rng, randomText(rng, 200))
		r.ClientIP = ""
		rows = append(rows, r)
	}
	bodies := splitBodies(t, batchLimits{raw: 32 << 10, gz: 1 << 30}, rows)
	byIP := eventsByIP(t, bodies)
	n := 0
	for _, in := range byIP[""] {
		n += len(in)
	}
	require.Equal(t, 300, n)
}

// A retry whose backoff would end past the flush's time is not slept for.
func TestRetryNeverSleepsPastTheTime(t *testing.T) {
	smallParts(t, 16<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(n int, _ *http.Request) int {
		time.Sleep(450 * time.Millisecond)
		if n == 3 {
			return 503
		}
		return 0
	}
	a := floodApp(t, f.srv.URL)
	a.client.Timeout = 600 * time.Millisecond
	for i := 1; i <= 400; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	require.Greater(t, len(parts), 3)
	j := newShipJob(parts, 1, health)
	start := time.Now()
	err := a.shipParts(context.Background(), context.Background(), j)
	took := time.Since(start)
	require.ErrorIs(t, err, errFlushBudget)
	// Budget 1.4 s: three POSTs end at 1.35 s; the 200 ms backoff would end
	// at 1.55 s.
	require.Less(t, took, 1450*time.Millisecond)
	a.dropRows(j.lose(domainHealthDropDelivery), "", err)
}

// A retry whose backoff ends past the flush's time does not start, even
// when the time looked enough before the backoff.
func TestNoRetryStartsWhenItsBackoffEndsPastTheTime(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.status = func(int, *http.Request) int { return 503 }
	a := floodApp(t, f.srv.URL)
	checks := 0
	mayStart := func(time.Time) bool { checks++; return checks < 3 } // the third: after the backoff
	retries := 2
	err := a.shipWithRetryWait(context.Background(), context.Background(), gzipRows(t, "a"), &retries, mayStart)
	require.ErrorIs(t, err, errFlushBudget)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Equal(t, 1, f.posts, "no POST after the backoff")
}

// The flush's time covers every retry the flush may use, not one client
// timeout: parts keep shipping past one timeout while that time lasts.
func TestFlushTimeCoversEveryRetry(t *testing.T) {
	smallParts(t, 16<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.stored = func(int) { time.Sleep(60 * time.Millisecond) }
	a := floodApp(t, f.srv.URL)
	a.client.Timeout = 150 * time.Millisecond
	for i := 1; i <= 400; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	a.flushBatch(2, false)
	require.Greater(t, len(f.bodies()), 4, "precondition: longer than one client timeout")
	require.Zero(t, a.Dropped())
	require.Equal(t, 400, f.rowsOnce(t))
}

// halveAt picks the row boundary nearest the middle outside any IP's run of
// request events, and the middle when the part is one IP's run.
func TestHalveAtKeepsIPRunsWhole(t *testing.T) {
	part := func(ips ...string) batchPart {
		w := newPartWriter(batchLimits{}, batchLimits{})
		for i, ip := range ips {
			r := floodRow(i+1, len(ips), rand.New(rand.NewSource(1)), "ua")
			r.ClientIP = ip
			require.NoError(t, encodeRequestEventRow(w, 1, r))
		}
		parts, err := w.finish()
		require.NoError(t, err)
		parts[0].split = true
		return parts[0]
	}
	at := func(p batchPart) int {
		n, err := halveAt(p)
		require.NoError(t, err)
		return n
	}
	require.Equal(t, 2, at(part("a", "a", "b", "b", "b", "b")))
	require.Equal(t, 4, at(part("a", "a", "a", "a", "b", "c")))
	require.Equal(t, 3, at(part("a", "a", "a", "a", "a", "a")), "one IP: cut by time")
}

// A refused body that was not split (main's order) is not halved: it is
// dropped whole, as main drops it.
func TestUnsplitBodyRefusedAsTooLargeIsDroppedWhole(t *testing.T) {
	f := newLimitIngest(t, 2<<10, appMaxRaw)
	a := floodApp(t, f.srv.URL)
	recordWireFlood(a, 50)
	a.flushBatch(0, false)
	require.Equal(t, 1, f.posts)
	require.EqualValues(t, 50, a.Dropped())
}

// A part in a buffer far larger than itself (the first encode's, reused)
// is copied out, so what waits holds about its own size.
func TestSmallPartLeavesTheLargeBuffer(t *testing.T) {
	rng := rand.New(rand.NewSource(15))
	first := newPartWriter(batchLimits{}, batchLimits{raw: 1 << 30, gz: 256 << 10})
	var err error
	for err == nil {
		_, err = first.Write([]byte(randomText(rng, 2000) + "\n"))
	}
	require.ErrorIs(t, err, errOverLimits)
	w := first.splitWriter(batchLimits{raw: 1 << 30, gz: 256 << 10})
	_, err = w.Write([]byte("small\n"))
	require.NoError(t, err)
	parts, err := w.finish()
	require.NoError(t, err)
	require.Len(t, parts, 1)
	require.LessOrEqual(t, cap(parts[0].body), 2*len(parts[0].body))
}

// At a stop, the final flush ships before the parts Stop put back, without
// cutting the POST under way.
func TestFinalFlushShipsBeforePartsPutBack(t *testing.T) {
	smallParts(t, 8<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	entered := make(chan struct{})
	f.stored = func(n int) {
		if n == 1 {
			close(entered)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// A slow final encode: the flush Stop cut short must still wait for it.
	testHookFinalDrain = func() { time.Sleep(300 * time.Millisecond) }
	t.Cleanup(func() { testHookFinalDrain = nil })
	a := newTestApp(t, f.srv.URL, "key")
	realisticShutdownConfig(a)
	defer finishShipper(t, a)
	a.cfg.flushInterval = time.Hour // no tick drains the late row
	for i := 1; i <= 200; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	require.NoError(t, a.Start())
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	a.enqueueShip(newShipJob(parts, a.cfg.maxRetries, health))
	<-entered
	a.Record(Key{VhostID: 9_999, Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	stopWithin(t, a, 10*time.Second)
	raws := f.raws()
	require.Greater(t, len(raws), 3, "precondition: the flush was split")
	require.Contains(t, string(raws[1]), `"vhost_id":9999,`, "the final flush right after the POST under way")
	require.Equal(t, 201, f.rowsOnce(t))
	require.Zero(t, a.Dropped())
}

// A flush with a part refused for good as Stop begins is not reported as
// shipped: the parts after it are dropped, not put back.
func TestPartlyLostFlushIsNotReportedShipped(t *testing.T) {
	smallParts(t, 8<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	entered, stopping := make(chan struct{}), make(chan struct{})
	f.status = func(n int, _ *http.Request) int {
		if n == 1 {
			close(entered)
			<-stopping
			time.Sleep(50 * time.Millisecond)
			return 429
		}
		return 0
	}
	a := newTestApp(t, f.srv.URL, "key")
	realisticShutdownConfig(a)
	defer finishShipper(t, a)
	a.cfg.flushInterval = 20 * time.Millisecond
	for i := 1; i <= 200; i++ {
		a.Record(Key{VhostID: uint32(i), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
	}
	okBefore := counterValue(metricRetiredShip.WithLabelValues("ok"))
	require.NoError(t, a.Start())
	<-entered
	close(stopping)
	stopWithin(t, a, 10*time.Second)
	require.Equal(t, 1, f.posts, "nothing after the refused part")
	require.EqualValues(t, 200, a.Dropped())
	require.Equal(t, okBefore, counterValue(metricRetiredShip.WithLabelValues("ok")))
}

// The final flush is queued at the head, and a full queue drops the oldest
// flush after it, never the final one.
func TestFinalFlushIsQueuedFirst(t *testing.T) {
	q := newShipQueue()
	job := func(final bool) *shipJob {
		j := newShipJob([]batchPart{{body: []byte("x"), rows: 1}}, 0, nil)
		j.final = final
		return j
	}
	older, newer, final := job(false), job(false), job(true)
	require.Nil(t, q.push(older))
	require.Nil(t, q.push(newer))
	require.Same(t, older, q.push(final), "the oldest flush goes, not the final one")
	got, ok := q.pop()
	require.True(t, ok)
	require.Same(t, final, got)
	got, _ = q.pop()
	require.Same(t, newer, got)

	q = newShipQueue()
	final, older, newer = job(true), job(false), job(false)
	require.Nil(t, q.push(final))
	require.Nil(t, q.push(older))
	require.Same(t, older, q.push(newer), "a full queue keeps the final flush")
	got, _ = q.pop()
	require.Same(t, final, got)
}

// A flush the shipper took up as Stop began waits for the final flush and
// goes behind it.
func TestFinalFlushOvertakesAFlushWaitingForIt(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	a.shipQ = newShipQueue()
	a.shipDone = make(chan struct{})
	a.shutdownReady = make(chan struct{})
	a.tickCtx, a.tickCancel = context.WithCancel(context.Background())
	a.attemptCtx, a.attemptCancel = context.WithCancel(context.Background())
	t.Cleanup(a.attemptCancel)
	a.tickCancel()
	a.beginShutdownShipping()
	a.enqueueShip(newShipJob([]batchPart{{body: gzipRows(t, "earlier"), rows: 1}}, 0, nil))
	go a.shipLoop()
	require.Eventually(t, func() bool {
		a.shipQ.mu.Lock()
		defer a.shipQ.mu.Unlock()
		return len(a.shipQ.jobs) == 0
	}, 5*time.Second, time.Millisecond, "the shipper took the earlier flush up")
	final := newShipJob([]batchPart{{body: gzipRows(t, "final"), rows: 1}}, 0, nil)
	final.shutdown, final.final = true, true
	a.enqueueShip(final)
	a.finalQueued()
	a.shipQ.close()
	select {
	case <-a.shipDone:
	case <-time.After(5 * time.Second):
		t.Fatal("shipLoop did not finish")
	}
	raws := f.raws()
	require.Len(t, raws, 2)
	require.Contains(t, string(raws[0]), `"final"`)
	require.Contains(t, string(raws[1]), `"earlier"`)
}

// WAF detections ship after the challenge rows, even when those fill more
// than one part.
func TestDetectionsShipAfterChallengeRows(t *testing.T) {
	smallParts(t, 2<<10)
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	f.keep = true
	a := floodApp(t, f.srv.URL)
	a.cfg.fingerprintMaxKeys, a.cfg.fingerprintIpMaxKeys = 1_000, 1_000
	a.fpMap, a.fpIpMap = map[fingerprintKey]*fingerprintCounter{}, map[fingerprintIpKey]*fingerprintCounter{}
	a.cfg.l4SniMaxKeys = 1_000
	a.hashSalt = "test-salt"
	rng := rand.New(rand.NewSource(16))
	for i := range 30 {
		ip := fmt.Sprintf("10.1.0.%d", i)
		a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: ip, outcome: "passed", source: "automatic"})
		a.RecordCorazaDetection(corazaDetection{TsUnixSec: uint32(floodTsMs / 1000), VhostID: 3, RuleID: 942100, Severity: "CRITICAL", TxID: fmt.Sprint(i), ClientIP: ip})
		a.RecordFingerprint(fmt.Sprintf("%032x", i), fmt.Sprintf("t13d1516h2_%012x_%012x", i, i), ip)
		a.RecordL4Ip(ip, "example.test")
		a.Record(Key{VhostID: uint32(i + 1), Status: 200, Method: "GET"}, CounterDelta{BytesIn: 1})
		a.RecordUnique(uint32(floodTsMs/60_000), uint32(i+1), uint64(i))
		a.RecordEdgeVerifyAttempt(edgeVerifyAttemptKey{vhost: "v", pathBucket: fmt.Sprintf("/p%d", i), outcome: "passed"})
		for k := range 4 {
			r := floodRow(4*i+k+1, 120, rng, "ua")
			r.ClientIP = ip
			a.RecordRequestEvent(r)
		}
	}
	a.flushBatch(0, false)
	require.Zero(t, a.Dropped())
	bodies := f.bodies()
	require.Greater(t, bodies[1].types["challenge_attempt"], 0, "precondition: challenge rows fill more than one part")
	kinds, events := map[string]bool{}, 0
	for _, b := range bodies {
		for k := range b.types {
			kinds[k] = true
		}
		if b.types["request_event"] > 0 {
			events++
		}
	}
	require.Greater(t, events, 1, "precondition: events fill more than one part")
	for _, k := range []string{"counter", "uniques", "edge_verify_attempt", "coraza_detection", "l4_fingerprint", "l4_fingerprint_ip", "l4_ip_sni"} {
		require.True(t, kinds[k], "precondition: a %s row", k)
	}
	requireShipOrder(t, bodies)
	// Row by row: challenges, counters, uniques, edge verify, events, then
	// detections, fingerprints and layer 4.
	stage := map[string]int{"challenge_attempt": 1, "counter": 2, "uniques": 3, "edge_verify_attempt": 4, "request_event": 5,
		"coraza_detection": 6, "l4_fingerprint": 7, "l4_fingerprint_ip": 7, "l4_ip_sni": 8}
	last, lastType := 0, ""
	for _, raw := range f.raws() {
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var r struct {
				Type string `json:"_type"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			if st := stage[r.Type]; st > 0 {
				require.GreaterOrEqual(t, st, last, "%s after %s", r.Type, lastType)
				last, lastType = st, r.Type
			}
		}
	}
}

// A split flush writes solved passes, then the other answers, then the
// markers that answers are missing, then the pages shown, so a lost part
// never leaves a page without the answer that erases it or the marker, or a
// failure without the pass.
func TestChallengeAnswersShipBeforePages(t *testing.T) {
	smallParts(t, 2<<10)
	a := floodApp(t, "http://not-used.invalid")
	outcomes := []string{"issued_document", "issued_other", "not_shown_api", "passed", "passed_recently", "passed_fallback", "passed_recently_fallback", "failed", "failed_render_pixel", "issued"}
	for i := range 40 {
		for _, o := range outcomes {
			a.RecordChallengeAttempt(challengeAttemptKey{vhost: "v", ip: fmt.Sprintf("10.2.0.%d", i), outcome: o, source: "automatic"})
		}
	}
	for m := range 30 {
		addChallengeLoss(a.ProxyServerIDValue, uint32(29_000_000+m), 1)
	}
	parts, _, health, ok := a.drainAndEncodeParts(false)
	require.True(t, ok)
	t.Cleanup(func() { health.release() })
	require.Greater(t, len(parts), 2)
	class := func(outcome, source string) int {
		switch {
		case strings.HasPrefix(outcome, "passed"):
			return 0
		case isChallengePageOutcome(outcome, source):
			return 3
		}
		return 1
	}
	phase, seen := 0, map[int]int{}
	for _, p := range parts {
		for _, line := range bytes.Split(bytes.TrimSpace(inflate(t, p.body)), []byte("\n")) {
			var r struct {
				Type    string `json:"_type"`
				Outcome string `json:"outcome"`
				Source  string `json:"source"`
			}
			require.NoError(t, json.Unmarshal(line, &r))
			c := class(r.Outcome, r.Source)
			switch r.Type {
			case "challenge_loss":
				c = 2
			case "challenge_attempt":
			default:
				continue
			}
			require.GreaterOrEqual(t, c, phase, "%s after a later kind of challenge row", r.Outcome)
			phase = c
			seen[c]++
		}
	}
	require.Equal(t, map[int]int{0: 160, 1: 120, 2: 30, 3: 120}, seen)
}

// An IP too large to share a part but within both limits alone, up to the
// exact gzip or inflated limit, ships whole in a part of its own, and the
// next IP is cut from it as usual.
func TestIPThatFitsAloneByTheRealLimitIsWhole(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	var rows []requestEventRow
	for i := range 1_100 {
		k := min(i/50, 1) + i/1_050
		r := floodRow(i+1, 2_000, rng, randomText(rng, []int{600, 1500, 600}[k]))
		r.ClientIP = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}[k]
		rows = append(rows, r)
	}
	// The second IP's exact sizes alone, as its part writes it.
	var alone, raw bytes.Buffer
	zw := gzip.NewWriter(&alone)
	for _, r := range rows[50:1_050] {
		require.NoError(t, encodeRequestEventRow(io.MultiWriter(zw, &raw), 42, r))
	}
	require.NoError(t, zw.Close())
	require.Greater(t, alone.Len(), gzipSlack, "precondition: within the 1 MiB reserve of the limit")
	for _, c := range []struct {
		name string
		lim  batchLimits
		less func(*batchLimits)
	}{
		{"gzip", batchLimits{raw: 64 << 20, gz: alone.Len()}, func(l *batchLimits) { l.gz-- }},
		{"both", batchLimits{raw: raw.Len(), gz: alone.Len()}, func(l *batchLimits) { l.raw-- }},
	} {
		byIP := eventsByIP(t, splitBodies(t, c.lim, rows))
		require.Len(t, byIP["10.0.0.1"], 1, c.name)
		require.Len(t, byIP["10.0.0.2"], 1, "%s: it fits one part exactly", c.name)
		require.Len(t, byIP["10.0.0.3"], 1, c.name)
		for part := range byIP["10.0.0.3"] {
			require.NotContains(t, byIP["10.0.0.2"], part, "%s: the next IP starts a part of its own", c.name)
		}
		c.less(&c.lim)
		require.Greater(t, len(eventsByIP(t, splitBodies(t, c.lim, rows))["10.0.0.2"]), 1, "%s: one byte less and it is cut", c.name)
	}
}

// Bodies waiting to ship are not charged to the buffers, as on main: three
// flushes held by a slow ingest leave the next window, and an IP's share
// of errors in it, as they would be with nothing waiting.
func TestWaitingFlushesLeaveTheNextWindowAsOnMain(t *testing.T) {
	f := newLimitIngest(t, appMaxBody, appMaxRaw)
	gate := make(chan struct{})
	f.status = func(int, *http.Request) int { <-gate; return 204 } // no decode: quick under -race
	a := floodApp(t, f.srv.URL)
	g := newMemGovernor(40<<20, func() (uint64, bool) { return 0, true }, nil)
	a.memGov, a.requestEvents.gov = g, g
	a.cfg.flushInterval = time.Hour
	require.NoError(t, a.Start())
	defer finishShipper(t, a)
	rng := rand.New(rand.NewSource(5))
	ua := make([]byte, 1000)
	row := func(k, i int, ip string, status uint16) requestEventRow {
		for j := range ua {
			ua[j] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"[rng.Intn(64)]
		}
		r := floodRow(i, 6000, rng, string(ua))
		r.ClientIP, r.Status = ip, status
		if ip == "" {
			r.ClientIP = fmt.Sprintf("10.%d.%d.%d", k, i/250%250, i%250)
		}
		return r
	}
	for k := 0; k < 3; k++ {
		for i := 0; i < 6000; i++ {
			a.RecordRequestEvent(row(k, i, "", 200))
		}
		a.enqueueFlush()
	}
	const visitor = "198.51.100.9"
	for i := 0; i < 6000; i++ {
		a.RecordRequestEvent(row(3, i, "", 200))
		if i < 3600 && i%60 == 0 {
			a.RecordRequestEvent(row(3, i, visitor, 404))
		}
		if i >= 4800 && i%20 == 0 {
			a.RecordRequestEvent(row(3, i, visitor, 200))
		}
	}
	r := a.requestEvents
	r.mu.Lock()
	rows, overflow, pressure := r.rows, r.window.BufferFull+r.window.Memory, g.pressure()
	r.mu.Unlock()
	r.drain() // a small final flush
	close(gate)
	stopWithin(t, a, 30*time.Second)
	require.Less(t, pressure, pressureSampleStart, "precondition: no sampling in this window")
	require.Zero(t, overflow)
	fail, ok := 0, 0
	for _, x := range rows {
		require.Equal(t, uint16(1), x.SampleRate)
		if x.ClientIP == visitor && x.Status == 404 {
			fail++
		} else if x.ClientIP == visitor {
			ok++
		}
	}
	require.Equal(t, [2]int{60, 60}, [2]int{fail, ok})
}

// A flush's time is every attempt to the client timeout and the backoffs
// between them, as one body had on main.
func TestFlushBudgetCoversEveryAttempt(t *testing.T) {
	a := floodApp(t, "http://not-used.invalid")
	a.client.Timeout = 10 * time.Second
	require.Equal(t, 10*time.Second, a.flushBudget(0))
	require.Equal(t, 31*time.Second, a.flushBudget(2))
	require.Equal(t, 43400*time.Millisecond, a.flushBudget(3))
}

// A first encode refused only at its gzip trailer has written the health
// rows already; the split encode counts them once.
func TestSecondEncodeCountsHealthOnce(t *testing.T) {
	domainHealthBudgetGuard(t)
	a := floodApp(t, "http://not-used.invalid")
	recordWireFlood(a, 2_000)
	recordHealthKeys(a, 0, 30)
	rows, _ := a.requestEvents.drain()
	frame := a.prepareDomainHealth(a.drainDomainHealth(), domainHealthRawFrameBytes)
	require.NotNil(t, frame)
	t.Cleanup(func() { frame.finishEncoding(); frame.lease.release() })
	one, err := encodeBatchWith(batchParts{domainHealth: frame}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
	require.NoError(t, err)
	parts, err := encodeBatchSplit(batchParts{domainHealth: frame, limits: batchLimits{raw: 1 << 30, gz: len(one) - 1}}, 42, 1, nil, nil, nil, l4IpSnap{}, nil, nil, nil, nil, nil, rows)
	require.NoError(t, err)
	require.Greater(t, len(parts), 1)
	n := 0
	for _, p := range parts {
		n += p.health
	}
	require.Equal(t, 30, n)
}
