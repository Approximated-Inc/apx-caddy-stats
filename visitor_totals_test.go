package apxstats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"net/http"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/stretchr/testify/require"
)

var testTools = &VisitorTotalsConfig{ToolVersion: "v1", ToolWords: []string{"curl", "go-http", "java/"}}

// testLedger gives the test a ledger of its own, by a clock that it sets.
func testLedger(t *testing.T) *atomic.Int64 {
	t.Helper()
	old, oldNow, now := ledger, ledgerNow, new(atomic.Int64)
	ledger, ledgerNow = &windowLedger{}, now.Load
	t.Cleanup(func() { ledger, ledgerNow = old, oldNow })
	return now
}

// totalsApp is lossApp with the setting on.
func totalsApp(t *testing.T) (*StatsApp, *limitIngest) {
	t.Helper()
	require.Zero(t, totalsInUse.Load(), "an earlier test still holds visitors")
	require.Zero(t, requestReserveHeld.Load())
	testLedger(t)
	a, f := lossApp(t)
	withTotals(a)
	return a, f
}

func withTotals(a *StatsApp) {
	a.requestEvents.tool = newToolWords(testTools)
	ledger.start()
}

type visitorRecord struct {
	WindowID    string   `json:"window_id"`
	Hour        int64    `json:"hour"`
	ClientIP    string   `json:"client_ip"`
	Origin      uint32   `json:"origin"`
	Origin4xx   uint32   `json:"origin_4xx"`
	Seen        uint32   `json:"seen"`
	Tool        uint32   `json:"tool"`
	Paths       []uint32 `json:"paths"`
	LeftOther   []uint32 `json:"left_other"`
	LeftBrowser []uint32 `json:"left_browser"`
}

type wireRow struct {
	Type          string `json:"_type"`
	RequestID     string `json:"request_id"`
	WindowID      string `json:"window_id"`
	TsMs          int64  `json:"ts_ms"`
	ClientIP      string `json:"client_ip"`
	PathBucket    string `json:"path_bucket"`
	Status        uint16 `json:"status"`
	UA            string `json:"ua"`
	FrontProxy    string `json:"front_proxy"`
	Disposition   string `json:"disposition"`
	DefenseExempt bool   `json:"defense_exempt"`
	SampleRate    int    `json:"sample_rate"`
}

func lines(t *testing.T, raws [][]byte, prefix []byte, f func([]byte)) {
	t.Helper()
	for _, raw := range raws {
		for _, line := range bytes.Split(raw, newlineBytes) {
			if bytes.HasPrefix(line, prefix) {
				f(line)
			}
		}
	}
}

var totalRowPrefix = []byte(`{"_type":"visitor_total"`)

func arrivedRecords(t *testing.T, raws [][]byte) (out []visitorRecord) {
	lines(t, raws, totalRowPrefix, func(line []byte) {
		var r visitorRecord
		require.NoError(t, json.Unmarshal(line, &r))
		out = append(out, r)
	})
	return out
}

func arrivedWindows(t *testing.T, raws [][]byte) (out []windowRow) {
	lines(t, raws, []byte(`{"_type":"request_window"`), func(line []byte) {
		var r windowRow
		require.NoError(t, json.Unmarshal(line, &r))
		out = append(out, r)
	})
	return out
}

func wireRows(t *testing.T, raws [][]byte) (out []wireRow) {
	lines(t, raws, eventRowPrefix, func(line []byte) {
		var r wireRow
		require.NoError(t, json.Unmarshal(line, &r))
		out = append(out, r)
	})
	return out
}

type visitorHour struct {
	ip   string
	hour int64
}

type tally struct {
	origin, errors, seen, tool uint64
	leftOther, leftBrowser     uint64
	paths                      map[uint32]bool
}

func (v *tally) count(front, disp string, status uint16, ua, bucket string) {
	v.seen++
	if ua == "" || testToolRe.MatchString(strings.ToLower(ua)) {
		v.tool++
	}
	if front != "" || (disp != dispServed && disp != dispChallengePassedPrior) {
		return
	}
	v.origin++
	if status/100 == 4 {
		v.errors++
		v.paths[pathHash(bucket)] = true
	}
}

var testToolRe = regexp.MustCompile("^$|curl|go-http|java/")

func tallyOf(m map[visitorHour]*tally, ip string, ms int64) *tally {
	k := visitorHour{ip, ms / hourMs}
	if m[k] == nil {
		m[k] = &tally{paths: map[uint32]bool{}}
	}
	return m[k]
}

// judged is what the app makes of the bodies that arrived, once the process is
// done: the records of the windows that lost rows, the rows of the others, and
// the hours it judges no share in. windows counts those judged by records.
func judged(t *testing.T, raws [][]byte) (got map[visitorHour]*tally, lost map[int64]bool, windows int) {
	t.Helper()
	got, lost = map[visitorHour]*tally{}, map[int64]bool{}
	lose := func(fromMs, toMs int64) {
		for h := fromMs / hourMs; h <= toMs/hourMs; h++ {
			lost[h] = true
		}
	}
	known, seqs := map[string]windowRow{}, map[uint64]windowRow{}
	for _, w := range arrivedWindows(t, raws) {
		known[w.name()], seqs[w.Seq] = w, w
	}
	order := slices.Sorted(maps.Keys(seqs))
	for i, seq := range order {
		w := seqs[seq]
		if _, ok := seqs[w.Prev]; !ok && w.Prev > 0 {
			from := w.SinceMs
			if i > 0 {
				from = seqs[order[i-1]].ThroughMs
			}
			lose(from, w.FromMs)
		}
		for _, before := range order[:i] { // the ledger's rule
			require.True(t, w.FirstMs == 0 || w.FirstMs >= seqs[before].ThroughMs)
		}
	}
	rows, records := map[string]map[int64]map[string]bool{}, map[string]map[int64]map[string]visitorRecord{}
	for _, r := range arrivedRecords(t, raws) {
		m := records[r.WindowID]
		if m == nil {
			m = map[int64]map[string]visitorRecord{}
			records[r.WindowID] = m
		}
		if m[r.Hour] == nil {
			m[r.Hour] = map[string]visitorRecord{}
		}
		m[r.Hour][r.ClientIP] = r
	}
	for _, r := range wireRows(t, raws) {
		w, ok := known[r.WindowID]
		if !ok {
			lose(r.TsMs, r.TsMs)
			continue
		}
		m := rows[r.WindowID]
		if m == nil {
			m = map[int64]map[string]bool{}
			rows[r.WindowID] = m
		}
		h := r.TsMs / hourMs
		if m[h] == nil {
			m[h] = map[string]bool{}
		}
		if w.Lost > 0 || m[h][r.RequestID] {
			continue
		}
		m[h][r.RequestID] = true
		if !r.DefenseExempt {
			tallyOf(got, r.ClientIP, r.TsMs).count(r.FrontProxy, r.Disposition, r.Status, r.UA, r.PathBucket)
		}
	}
	var left []visitorRecord
	for id, w := range known {
		if w.Lost > 0 && w.ToolVersion != "v1" {
			lose(w.FirstMs, w.LastMs)
			continue
		}
		for i, h := range w.Hours {
			if w.Lost == 0 && len(rows[id][h]) != int(w.Rows[i]) || w.Lost > 0 && len(records[id][h]) != int(w.Records[i]) {
				lost[h] = true
			}
		}
		if w.Lost == 0 {
			require.Empty(t, records[id])
			continue
		}
		windows++
		for h, m := range records[id] {
			for _, r := range m {
				if r.LeftOther != nil {
					left = append(left, r)
					continue
				}
				v := tallyOf(got, r.ClientIP, h*hourMs)
				v.origin, v.errors, v.seen, v.tool = v.origin+uint64(r.Origin), v.errors+uint64(r.Origin4xx), v.seen+uint64(r.Seen), v.tool+uint64(r.Tool)
				for _, p := range r.Paths {
					v.paths[p] = true
				}
			}
		}
	}
	for _, r := range left {
		for k, v := range got {
			if k.hour == r.Hour {
				b := leftBucketOf(k.ip)
				v.leftOther += uint64(r.LeftOther[b])
				v.leftBrowser += uint64(r.LeftBrowser[b])
			}
		}
	}
	return got, lost, windows
}

// requireNeverWorse: no share or path count of an hour that is judged is
// above what the visitor's own requests say. It reports how many are equal.
func requireNeverWorse(t *testing.T, sent, got map[visitorHour]*tally, lost map[int64]bool, msg string) (same, judgedHours int) {
	t.Helper()
	for k, v := range got {
		if lost[k.hour] {
			continue
		}
		judgedHours++
		s := sent[k]
		require.NotNil(t, s, msg)
		require.LessOrEqual(t, v.errors, s.errors, msg)
		require.LessOrEqual(t, v.tool, s.tool, msg)
		require.GreaterOrEqual(t, v.origin-v.errors+v.leftOther, s.origin-s.errors, "%s: %v", msg, k)
		require.GreaterOrEqual(t, v.seen-v.tool+v.leftBrowser, s.seen-s.tool, "%s: %v", msg, k)
		for p := range v.paths {
			require.True(t, s.paths[p], msg)
		}
		if v.origin == s.origin && v.errors == s.errors && v.seen == s.seen && v.tool == s.tool && min(len(v.paths), maxErrorPaths) == min(len(s.paths), maxErrorPaths) {
			same++
		}
	}
	return same, judgedHours
}

func randomRow(rng *rand.Rand, i int, ms int64, ips int) requestEventRow {
	row := floodRow(i, 1<<20, rng, []string{"Mozilla/5.0 (X11)", "CURL/8", "", "Java/17", "Mozilla " + fmt.Sprint(rng.Intn(1e6))}[min(rng.Intn(9), 4)])
	n := rng.Intn(ips)
	row.ClientIP = fmt.Sprintf("198.51.%d.%d", n>>8, n&255)
	if n%5 == 0 {
		row.ClientIP = fmt.Sprintf("2001:db8::%x", n+1)
	}
	row.TsUnixMs = ms
	row.Status = []uint16{200, 200, 404, 499, 500, 301}[rng.Intn(6)]
	row.PathBucket = fmt.Sprintf("/p/%d/*", rng.Intn(30))
	row.Disposition = []string{dispServed, dispServed, dispServed, dispWafBlocked, dispChallengePassedPrior, dispRateLimited}[rng.Intn(6)]
	row.FrontProxy = []string{"", "", "", "", "cloudflare"}[rng.Intn(5)]
	row.DefenseExempt = rng.Intn(10) == 0
	return row
}

// leftBucketOf is where an address's uncounted requests are, as the app finds it.
func leftBucketOf(ip string) uint64 {
	b := netip.MustParseAddr(ip).As16()
	return xxhash.Sum64(b[:]) % leftBuckets
}

func countSent(m map[visitorHour]*tally, row requestEventRow) {
	if row.DefenseExempt {
		return // in no share, and in no record
	}
	tallyOf(m, row.ClientIP, row.TsUnixMs).count(row.FrontProxy, row.Disposition, row.Status, row.UA, row.PathBucket)
}

// Random floods over an hour boundary on two apps of one process, through
// refusals, 413s, evictions, batches stored but not acknowledged, small parts
// and a small table: in every hour the app judges, no visitor looks worse
// than all of its requests say. Without a fault every count is exact.
func TestTotalsNeverMakeAVisitorLookWorse(t *testing.T) {
	exact, inexact, windows := 0, 0, 0
	for seed := int64(1); seed <= 16; seed++ {
		rng := rand.New(rand.NewSource(seed))
		a, f := totalsApp(t)
		now := testLedger(t)
		start := (floodTsMs/hourMs+1)*hourMs - 60_000
		now.Store(start - 2*hourMs)
		withTotals(a)
		b := newTestApp(t, f.srv.URL, "key", func(a *StatsApp) { a.ProxyServerIDValue = 9730000 })
		b.machineID, b.requestEvents = "m1", newRequestEventRecorderV2(200_000, 2000, nil)
		withTotals(b)
		a.requestEvents.maxRows, b.requestEvents.blockedThreshold = 200+rng.Intn(1000), 50+rng.Intn(300)
		faults, small := seed%2 == 0, seed%4 >= 2
		setMaxVisitors(t, 32_768)
		if small {
			setMaxVisitors(t, int64(20+rng.Intn(100)))
		}
		if faults {
			smallParts(t, 8<<10+rng.Intn(64<<10))
			f.maxBody = 2<<10 + rng.Intn(64<<10)
			f.status = func(int, *http.Request) int { return []int{0, 0, 0, 0, 400, 503}[rng.Intn(6)] }
		}
		sent := map[visitorHour]*tally{}
		for w := int64(0); w < 5; w++ {
			for i, n := 0, 200+rng.Intn(3000); i < n; i++ {
				now.Store(start + w*30_000 + int64(i*30_000/n))
				app := []*StatsApp{a, b}[rng.Intn(2)]
				row := randomRow(rng, i, now.Load(), 200)
				countSent(sent, row)
				app.RecordRequestEvent(row)
				if rng.Intn(n) == 0 {
					app.flushBatch(rng.Intn(2), false)
				}
			}
			a.flushBatch(rng.Intn(2), false)
			b.flushBatch(rng.Intn(2), rng.Intn(2) == 0)
		}
		f.status, f.maxBody = nil, appMaxBody
		a.flushBatch(0, false)
		b.flushBatch(0, true)
		raws := f.raws()
		if faults && len(raws) > 0 { // stored, answered too late, sent again
			raws = append(raws, raws[rng.Intn(len(raws))])
		}
		got, lost, complete := judged(t, raws)
		windows += complete
		msg := fmt.Sprintf("seed %d", seed)
		same, all := requireNeverWorse(t, sent, got, lost, msg)
		if !faults {
			require.Empty(t, lost, msg)
			require.Positive(t, complete, msg)
		}
		if !faults && !small {
			require.Equal(t, len(sent), len(got), msg)
			require.Equal(t, all, same, msg)
		}
		exact += same
		inexact += all - same
		require.Zero(t, totalsInUse.Load(), msg)
		require.Zero(t, requestReserveHeld.Load(), msg)
	}
	t.Logf("%d windows with totals, %d visitor-hours exact, %d kinder than the truth", windows, exact, inexact)
	require.Greater(t, windows, 50)
	require.Positive(t, inexact)
}

func setMaxVisitors(t *testing.T, n int64) {
	old := totalsMaxVisitors
	totalsMaxVisitors = n
	t.Cleanup(func() { totalsMaxVisitors = old })
}

// With the setting off a window that loses rows sends what it always did. With
// it on, one that loses none names itself and says what it sends.
func TestNothingIsCountedWithoutTheSettingOrALoss(t *testing.T) {
	bodies := func(tool *VisitorTotalsConfig, maxRows, n int) []byte {
		a, f := lossApp(t)
		testLedger(t)
		a.requestEvents.maxRows = maxRows
		if tool != nil {
			withTotals(a)
		}
		rng := rand.New(rand.NewSource(1))
		for i := range n {
			a.RecordRequestEvent(randomRow(rng, i, floodTsMs, 50))
		}
		a.flushBatch(0, false)
		return regexp.MustCompile(`"window_id":"[0-9a-f]{16}"`).ReplaceAll(bytes.Join(f.raws(), nil), []byte(`"window_id":""`))
	}
	on := bodies(testTools, 1000, 500)
	name := regexp.MustCompile(`,"window_id":"[0-9a-f]{8}-1"`)
	require.Len(t, name.FindAll(on, -1), 500)
	on = regexp.MustCompile(`(?m)^{"_type":"request_window".*\n`).ReplaceAll(name.ReplaceAll(on, nil), nil)
	require.Equal(t, string(bodies(nil, 1000, 500)), string(on), "no loss")
	off := bodies(nil, 400, 500)
	for _, word := range []string{"visitor", "tool_version", "request_window"} {
		require.NotContains(t, string(off), word)
	}
	require.Equal(t, 1, bytes.Count(off, []byte("window_id")), "only the report names the window")
	require.NotEqual(t, off, bodies(testTools, 400, 500))
}

// The setting reaches the recorder from the config, in mode_v2 only, and a
// list that would call everybody a tool is no list.
func TestTotalsSetting(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  *VisitorTotalsConfig
		v2   bool
		want bool
	}{
		"on":         {testTools, true, true},
		"absent":     {nil, true, false},
		"not v2":     {testTools, false, false},
		"no version": {&VisitorTotalsConfig{ToolWords: []string{"curl"}}, true, false},
		"no words":   {&VisitorTotalsConfig{ToolVersion: "v1"}, true, false},
		"empty word": {&VisitorTotalsConfig{ToolVersion: "v1", ToolWords: []string{"curl", ""}}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			testLedger(t)
			a, err := provisionApp(t, &IngestConfig{URL: "http://unused", AuthToken: "key",
				RequestEvents: &RequestEventsConfig{Enabled: true, ModeV2: c.v2, VisitorTotals: c.cfg}})
			require.NoError(t, err)
			require.Equal(t, c.want, a.requestEvents.tool != nil)
			require.Equal(t, c.want, ledger.started.Load())
		})
	}
	var c RequestEventsConfig
	require.NoError(t, json.Unmarshal([]byte(`{"visitor_totals":{"tool_version":"v1","tool_words":["curl"]}}`), &c))
	require.Equal(t, &VisitorTotalsConfig{ToolVersion: "v1", ToolWords: []string{"curl"}}, c.VisitorTotals)
}

func lossyWindow(a *StatsApp, n int, ms int64) {
	a.requestEvents.maxRows = n / 2
	for i := range n {
		row := servedAt(ms)
		row.ClientIP, row.Status, row.PathBucket = fmt.Sprintf("192.0.2.%d", i%250), 404, "/x"
		a.RecordRequestEvent(row)
	}
}

// Whatever a window loses on the way, its hour is lost with it, and what the
// table held is given back.
func TestAWindowThatLostSomethingOnTheWay(t *testing.T) {
	for name, lose := range map[string]func(*testing.T, *StatsApp, *limitIngest){
		"batch lost": func(_ *testing.T, a *StatsApp, f *limitIngest) {
			f.status = func(int, *http.Request) int { return 400 }
			a.flushBatch(0, false)
			f.status = nil
		},
		"never encoded": func(_ *testing.T, a *StatsApp, _ *limitIngest) { a.reportUnshippedEvents() },
		"records lost, the rest kept": func(t *testing.T, a *StatsApp, f *limitIngest) {
			smallParts(t, 8<<10)
			n := 0
			f.status = func(int, *http.Request) int { n++; return map[bool]int{true: 400}[n == 2] }
			a.flushBatch(0, false)
			require.Greater(t, n, 1)
			require.NotEmpty(t, arrivedWindows(t, f.raws()))
			f.status = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := totalsApp(t)
			now := testLedger(t)
			now.Store(floodTsMs)
			withTotals(a)
			lossyWindow(a, 500, floodTsMs)
			now.Add(30_000)
			lose(t, a, f)
			now.Add(hourMs)
			a.RecordRequestEvent(servedAt(now.Load()))
			a.flushBatch(0, false)
			_, lost, _ := judged(t, f.raws())
			require.Contains(t, lost, int64(floodTsMs/hourMs))
			require.NotContains(t, lost, int64(floodTsMs/hourMs)+1)
			require.Zero(t, totalsInUse.Load())
			require.Zero(t, requestReserveHeld.Load())
		})
	}
}

// A window over three clock hours claims nothing. One over two sends what it
// left out for both.
func TestTotalsNameTheirHours(t *testing.T) {
	for hours, want := range map[int64]int{0: 1, 1: 2, 2: 0} {
		a, f := totalsApp(t)
		setMaxVisitors(t, 10)
		start := floodTsMs / hourMs * hourMs
		a.RecordRequestEvent(servedAt(start))
		a.RecordRequestEvent(servedAt(start + hours*hourMs)) // early, so that its row is kept
		lossyWindow(a, 500, start)
		a.flushBatch(0, false)
		left := map[int64]bool{}
		records := arrivedRecords(t, f.raws())
		for _, r := range records {
			if r.ClientIP == "::" {
				left[r.Hour*hourMs-start] = true
				require.Len(t, r.LeftOther, leftBuckets)
				require.Len(t, r.LeftBrowser, leftBuckets)
			}
		}
		require.Len(t, left, want)
		w := arrivedWindows(t, f.raws())[0]
		require.Equal(t, 1+len(records), w.rowCount())
		require.Equal(t, want > 0, w.ToolVersion == "v1")
		rows, sent := map[int64]uint64{}, map[int64]uint64{}
		for _, r := range wireRows(t, f.raws()) {
			rows[r.TsMs/hourMs]++
		}
		for _, r := range records {
			sent[r.Hour]++
		}
		for i, h := range w.Hours {
			require.Equal(t, []uint64{rows[h], sent[h]}, []uint64{w.Rows[i], w.Records[i]})
		}
		require.Subset(t, w.Hours, slices.Collect(maps.Keys(rows)))
		if want > 0 {
			require.Subset(t, w.Hours, slices.Collect(maps.Keys(sent)))
		}
		require.Equal(t, []int64{start, start + hours*hourMs}, []int64{w.FirstMs, w.LastMs})
		require.Equal(t, w.name(), arrivedReports(t, f.raws())[0].WindowID)
	}
}

// On a small machine out of memory the rows leave room for the visitors, both
// stay in the reserve, and everything is given back.
func TestTotalsStayInTheReserve(t *testing.T) {
	a, f := reserveApp(t, "over the ceiling")
	withTotals(a)
	g := a.memGov
	for i := range 100_000 {
		row := servedAt(floodTsMs)
		row.ClientIP, row.Status, row.PathBucket = fmt.Sprintf("10.%d.%d.7", i%40_000>>8, i&255), 404, "/x"
		a.RecordRequestEvent(row)
		require.LessOrEqual(t, requestReserveHeld.Load(), int64(g.reqReserve))
	}
	require.Greater(t, a.requestEvents.totals.n, 8000)
	require.Greater(t, a.requestEvents.totals.reserve, g.reqReserve/3)
	share := g.bufferBytes.Load()
	a.flushBatch(0, false)
	require.Zero(t, requestReserveHeld.Load())
	require.Zero(t, totalsInUse.Load())
	require.LessOrEqual(t, g.bufferBytes.Load(), share)
	windows := arrivedWindows(t, f.raws())
	require.Len(t, arrivedRecords(t, f.raws()), windows[0].rowCount()-1)
	require.Greater(t, windows[0].rowCount(), 8000)

	// No room at all: the window says so by claiming nothing.
	g.reqReserve = 0
	lossyWindow(a, 100, floodTsMs)
	a.flushBatch(0, false)
	reports := arrivedReports(t, f.raws())
	windows = arrivedWindows(t, f.raws())
	require.Equal(t, 1, windows[1].rowCount())
	require.Empty(t, windows[1].ToolVersion)
	require.Positive(t, reports[len(reports)-1].Memory)
}

// A request from "::" must not take the place of the record of what was left out.
func TestTheUnspecifiedAddressHasNoRecord(t *testing.T) {
	a, f := totalsApp(t)
	a.requestEvents.maxRows = 1
	for range 3 {
		row := servedAt(floodTsMs)
		row.ClientIP = "::"
		a.RecordRequestEvent(row)
		a.RecordRequestEvent(servedAt(floodTsMs))
	}
	a.flushBatch(0, false)
	records := arrivedRecords(t, f.raws())
	require.Len(t, records, 2)
	require.NotEqual(t, "::", records[0].ClientIP)
	require.EqualValues(t, 3, records[1].LeftOther[leftBucketOf("::")])
}

// Who may take whose place at the cap, and what a visitor's paths hold.
func TestVisitorsAtTheCap(t *testing.T) {
	setMaxVisitors(t, 3)
	totals := newVisitorTotals(newToolWords(testTools), nil)
	defer totals.release()
	add := func(ip string, status uint16, ua, path string) {
		row := servedAt(floodTsMs)
		row.ClientIP, row.Status, row.UA, row.PathBucket = ip, status, ua, path
		totals.add(&row)
	}
	has := func() (out []string) {
		for i := range totals.n {
			out = append(out, ipString(totals.at(uint32(i)).key.ip))
		}
		return out
	}
	add("192.0.2.1", 404, "b", "/a")
	add("192.0.2.2", 200, "curl/8", "/")
	add("192.0.2.3", 200, "b", "/")
	add("192.0.2.4", 200, "b", "/")
	require.Equal(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, has(), "a clean one takes no place")
	add("192.0.2.5", 404, "b", "/a")
	require.Equal(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.5"}, has(), "one with an error takes a clean one's")
	add("192.0.2.6", 404, "b", "/a")
	require.Equal(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.5"}, has(), "none is left that is clean")

	for range 40 {
		add("192.0.2.1", 404, "b", "/a")
	}
	for i := range 30 {
		require.EqualValues(t, min(i+1, maxErrorPaths), totals.at(0).npaths)
		add("192.0.2.1", 404, "b", fmt.Sprintf("/b%d", i))
	}
}

func ipString(ip [16]byte) string { return netip.AddrFrom16(ip).Unmap().String() }

// The app joins these with what ClickHouse computes. The numbers are its
// xxHash64(path_bucket) & 0xffffffff and xxHash64(client_ip) % 16384.
func TestHashesAreClickHouses(t *testing.T) {
	require.EqualValues(t, 577748146, pathHash("/wp-login.php"))
	require.EqualValues(t, 2651570583, pathHash("/\u00e9/x"))
	totals := &visitorTotals{}
	for ip, bucket := range map[string]int{"192.0.2.7": 8943, "2001:db8::7": 6342} {
		totals.leave(netip.MustParseAddr(ip).As16(), 5, 6)
		require.Equal(t, [2]uint32{5, 6}, totals.left[bucket], ip)
	}
}

// The last request of a window is the first it loses: the flush counts what
// the requests after it would have.
func TestTheFlushCountsTheRest(t *testing.T) {
	a, f := totalsApp(t)
	a.requestEvents.maxRows = 300
	recordServed(a, 301)
	require.Equal(t, totalsFoldStep, a.requestEvents.totals.folded)
	a.flushBatch(0, false)
	records := arrivedRecords(t, f.raws())
	require.Len(t, records, 1)
	require.EqualValues(t, 301, records[0].Seen)
	// The waiting report of a window doesn't hold its table.
	totals := newVisitorTotals(newToolWords(testTools), nil)
	defer totals.release()
	addRequestLoss(requestLoss{PS: 42, WindowID: "w", Sampled: 1, totals: totals})
	require.Nil(t, takeRequestLoss(42)[0].totals)
}

// What the table holds is charged to the buffers' budget and given back, and
// a path that finds no room is left out.
func TestTotalsAreChargedForWhatTheyHold(t *testing.T) {
	g := newMemGovernor(1<<30, stubRSS(0), nil)
	totals := newVisitorTotals(newToolWords(testTools), g)
	require.EqualValues(t, totalsFixedBytes, g.bufferBytes.Load())
	row := servedAt(floodTsMs)
	totals.add(&row)
	require.EqualValues(t, totalsFixedBytes+totalsChunk*visitorBytes, g.bufferBytes.Load())

	free := int(g.shareBudget) - int(g.bufferBytes.Load())
	require.True(t, g.tryReserve(free))
	requestReserveHeld.Add(int64(g.reqReserve))
	row.Status, row.PathBucket = 404, "/x"
	totals.add(&row)
	require.EqualValues(t, 1, totals.at(0).origin4xx)
	require.Zero(t, totals.at(0).npaths)

	requestReserveHeld.Add(-int64(g.reqReserve))
	g.release(free)
	totals.add(&row)
	require.EqualValues(t, 1, totals.at(0).npaths)
	require.EqualValues(t, totalsFixedBytes+totalsChunk*visitorBytes+pathsBytes, g.bufferBytes.Load())
	totals.release()
	require.Zero(t, g.bufferBytes.Load())
}

func TestToolWordsAreTheAppsRegex(t *testing.T) {
	totals := newVisitorTotals(newToolWords(testTools), nil)
	rng := rand.New(rand.NewSource(3))
	const pieces = "curl|CuRl|go-http|Java/|java|cu|rl|go|-http| |/|\u00e9|K|\u212a|Mozilla"
	words := strings.Split(pieces, "|")
	tools := 0
	for range 50_000 {
		var ua string
		for range rng.Intn(5) {
			ua += words[rng.Intn(len(words))]
		}
		want := testToolRe.MatchString(strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + 32
			}
			return r
		}, ua))
		require.Equal(t, want, totals.isTool(ua), "%q", ua)
		tools += int(count(want))
	}
	require.Greater(t, tools, 1000)
	require.LessOrEqual(t, len(totals.seenUA), toolSeenMax)
}

// Requests, flushes and a second app at once, for -race.
func TestTotalsUnderConcurrentFlushes(t *testing.T) {
	a, f := totalsApp(t)
	b := newTestApp(t, f.srv.URL, "key", func(a *StatsApp) { a.ProxyServerIDValue = 9730000 })
	b.requestEvents = newRequestEventRecorderV2(300, 0, nil)
	withTotals(b)
	a.requestEvents.maxRows = 300
	apps := []*StatsApp{a, b}
	var wg sync.WaitGroup
	var mu sync.Mutex
	sent := map[visitorHour]*tally{}
	for g := range 8 {
		wg.Go(func() {
			rng := rand.New(rand.NewSource(int64(g)))
			for i := range 4000 {
				row := randomRow(rng, i, floodTsMs, 100)
				mu.Lock()
				countSent(sent, row)
				mu.Unlock()
				apps[g%2].RecordRequestEvent(row)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(5 * time.Millisecond):
		}
		for _, a := range apps {
			a.flushBatch(0, false)
		}
	}
	got, lost, windows := judged(t, f.raws())
	require.Empty(t, lost)
	require.Positive(t, windows)
	same, all := requireNeverWorse(t, sent, got, lost, "")
	require.Equal(t, []int{len(sent), len(sent)}, []int{same, all})
	require.Zero(t, totalsInUse.Load())
}

// The memory limits are charged for at least what the table really takes,
// at every size and with every place taken again and again.
func TestTotalsAreChargedForTheirHeap(t *testing.T) {
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	tool := newToolWords(testTools)
	for _, paths := range []bool{false, true} {
		for _, n := range []int{500, 900, 1800, 3600, 7200, 14_400, 28_800, 32_768} {
			g := newMemGovernor(8<<30, stubRSS(0), nil)
			before := heap()
			totals := newVisitorTotals(tool, g)
			for i := range 2*n + toolSeenMax {
				if i == n {
					setMaxVisitors(t, int64(totals.n)) // from here each new one takes a place
				}
				row := requestEventRow{ClientIP: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), TsUnixMs: floodTsMs, Status: 200, Disposition: dispServed, UA: "b"}
				if i >= n {
					row.Status = 404
				} else if paths {
					row.UA = fmt.Sprint(i)
				}
				if paths && i%2 == 0 {
					row.Status, row.PathBucket = 404, "/x"
				}
				totals.add(&row)
			}
			took, charged := heap()-before, g.bufferBytes.Load()
			t.Logf("paths=%v n=%d: heap %d, charged %d", paths, totals.n, took, charged)
			require.LessOrEqual(t, took, int64(charged))
			runtime.KeepAlive(totals)
			totals.release()
			setMaxVisitors(t, 32_768)
		}
	}
}
