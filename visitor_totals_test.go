package apxstats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/stretchr/testify/require"
)

var testTools = &VisitorTotalsConfig{ToolVersion: "v1", ToolWords: []string{"curl", "go-http", "java/"}}

// totalsApp is lossApp with the setting on, through Provision.
func totalsApp(t *testing.T) (*StatsApp, *limitIngest) {
	t.Helper()
	require.Zero(t, totalsInUse.Load(), "an earlier test still holds visitors")
	require.Zero(t, requestReserveHeld.Load())
	a, f := lossApp(t)
	withTotals(a)
	return a, f
}

func withTotals(a *StatsApp) { a.requestEvents.tool = newToolWords(testTools) }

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

func arrivedRecords(t *testing.T, raws [][]byte) (out []visitorRecord) {
	lines(t, raws, totalRowPrefix, func(line []byte) {
		var r visitorRecord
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

// judged is what the app makes of the bodies that arrived: the records of
// complete windows, the rows of the windows without a report, and the hours
// it judges no share in.
func judged(t *testing.T, raws [][]byte) (map[visitorHour]*tally, map[int64]bool, int) {
	t.Helper()
	windows, lost, found := map[string]*requestLoss{}, map[int64]bool{}, map[string]map[string]visitorRecord{}
	for _, l := range arrivedReports(t, raws) {
		w := windows[l.WindowID]
		if w == nil {
			w = &requestLoss{FirstMs: l.FirstMs, LastMs: l.LastMs}
			windows[l.WindowID] = w
		}
		w.FirstMs, w.LastMs = min(w.FirstMs, l.FirstMs), max(w.LastMs, l.LastMs)
		w.Undelivered, w.Visitors, w.ToolVersion = max(w.Undelivered, l.Undelivered), max(w.Visitors, l.Visitors), max(w.ToolVersion, l.ToolVersion)
	}
	for _, r := range arrivedRecords(t, raws) {
		if found[r.WindowID] == nil {
			found[r.WindowID] = map[string]visitorRecord{}
		}
		found[r.WindowID][fmt.Sprint(r.ClientIP, r.Hour)] = r
	}
	complete := map[string]bool{}
	for id, w := range windows {
		if w.Undelivered == 0 && w.Visitors > 0 && w.ToolVersion == "v1" && int(w.Visitors) == len(found[id]) {
			complete[id] = true
			continue
		}
		for h := w.FirstMs / hourMs; h <= w.LastMs/hourMs; h++ {
			lost[h] = true
		}
	}
	got, once := map[visitorHour]*tally{}, map[string]bool{}
	for _, r := range wireRows(t, raws) {
		if complete[r.WindowID] || once[r.RequestID] {
			continue
		}
		once[r.RequestID] = true
		if r.DefenseExempt {
			continue
		}
		if !strings.HasSuffix(r.WindowID, "-") || r.SampleRate > 1 {
			lost[r.TsMs/hourMs] = true
		}
		tallyOf(got, r.ClientIP, r.TsMs).count(r.FrontProxy, r.Disposition, r.Status, r.UA, r.PathBucket)
	}
	var left []visitorRecord
	for id := range complete {
		for _, r := range found[id] {
			if r.LeftOther != nil {
				left = append(left, r)
				continue
			}
			v := tallyOf(got, r.ClientIP, r.Hour*hourMs)
			v.origin, v.errors, v.seen, v.tool = v.origin+uint64(r.Origin), v.errors+uint64(r.Origin4xx), v.seen+uint64(r.Seen), v.tool+uint64(r.Tool)
			for _, p := range r.Paths {
				v.paths[p] = true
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
	return got, lost, len(complete)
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
		b := newTestApp(t, f.srv.URL, "key", func(a *StatsApp) { a.ProxyServerIDValue = 9730000 })
		b.machineID, b.requestEvents = "m2", newRequestEventRecorderV2(200_000, 2000, nil)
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
		start := (floodTsMs/hourMs+1)*hourMs - 60_000
		sent := map[visitorHour]*tally{}
		for w := int64(0); w < 5; w++ {
			for _, a := range []*StatsApp{a, b} {
				for i, n := 0, 100+rng.Intn(1500); i < n; i++ {
					row := randomRow(rng, i, start+w*30_000+int64(rng.Intn(30_000)), 200)
					countSent(sent, row)
					a.RecordRequestEvent(row)
				}
				a.flushBatch(rng.Intn(2), false)
			}
		}
		f.status, f.maxBody = nil, appMaxBody
		a.flushBatch(0, false)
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
// it on, one that loses none adds only the process's mark to its rows.
func TestNothingIsCountedWithoutTheSettingOrALoss(t *testing.T) {
	bodies := func(tool *VisitorTotalsConfig, maxRows, n int) []byte {
		a, f := lossApp(t)
		a.requestEvents.maxRows = maxRows
		a.requestEvents.tool = newToolWords(tool)
		rng := rand.New(rand.NewSource(1))
		for i := range n {
			a.RecordRequestEvent(randomRow(rng, i, floodTsMs, 50))
		}
		a.flushBatch(0, false)
		return regexp.MustCompile(`"window_id":"[0-9a-f]{16}"`).ReplaceAll(bytes.Join(f.raws(), nil), []byte(`"window_id":""`))
	}
	mark := []byte(`,"window_id":"` + processMark + `"`)
	marked := bodies(testTools, 1000, 500)
	require.Equal(t, 500, bytes.Count(marked, mark))
	require.Equal(t, bodies(nil, 1000, 500), bytes.ReplaceAll(marked, mark, nil), "no loss")
	off := bodies(nil, 400, 500)
	for _, word := range []string{"visitor", "tool_version"} {
		require.NotContains(t, string(off), word)
	}
	require.Equal(t, 1, bytes.Count(off, []byte("window_id")), "only the report names the window")
	require.NotEqual(t, off, bodies(testTools, 400, 500))
}

// Every row says whether its machine counts, in every window and from each
// live app, with or without a loss. The app relies on a row without it being
// from an image or config that may leave rows out unsaid.
func TestEveryRowNamesItsProcess(t *testing.T) {
	require.Regexp(t, `^[0-9a-f]{8}-$`, processMark)
	for _, split := range []bool{false, true} {
		a, f := totalsApp(t)
		b := newTestApp(t, f.srv.URL, "key", func(*StatsApp) {})
		b.requestEvents = newRequestEventRecorderV2(200_000, 2000, nil)
		withTotals(b)
		if split {
			smallParts(t, 8<<10)
		}
		want := map[string]int{processMark: 3}
		for range 3 {
			lossyWindow(a, 500, floodTsMs)
			b.RecordRequestEvent(servedAt(floodTsMs))
			a.flushBatch(0, false)
			b.flushBatch(0, false)
		}
		got := map[string]int{}
		for _, r := range wireRows(t, f.raws()) {
			got[r.WindowID]++
		}
		for _, l := range arrivedReports(t, f.raws()) {
			require.Regexp(t, `^`+processMark+`[0-9a-f]{16}$`, l.WindowID)
			want[l.WindowID] = 250
		}
		require.Len(t, want, 4)
		require.Equal(t, want, got)
	}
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
			a, err := provisionApp(t, &IngestConfig{URL: "http://unused", AuthToken: "key",
				RequestEvents: &RequestEventsConfig{Enabled: true, ModeV2: c.v2, VisitorTotals: c.cfg}})
			require.NoError(t, err)
			require.Equal(t, c.want, a.requestEvents.tool != nil)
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

// Whatever happens to a window's report, records or rows on the way, the
// report that arrives last claims no records and says rows are missing.
func TestLostTotalsAreNotClaimed(t *testing.T) {
	for name, lose := range map[string]func(*testing.T, *StatsApp, *limitIngest){
		"batch lost": func(_ *testing.T, a *StatsApp, f *limitIngest) {
			f.status = func(int, *http.Request) int { return 400 }
			a.flushBatch(0, false)
		},
		"never encoded": func(_ *testing.T, a *StatsApp, _ *limitIngest) { a.reportUnshippedEvents() },
		"records lost, rows and report kept": func(t *testing.T, a *StatsApp, f *limitIngest) {
			parts, _, _, _ := a.drainAndEncodeParts(false)
			require.Equal(t, 250+250, parts[0].events, "kept rows and records")
			parts[0].split = true
			halves, err := halve(parts[0], 1) // the report alone
			require.NoError(t, err)
			require.Len(t, halves[0].reports, 1)
			records, err := halve(halves[1], 100)
			require.NoError(t, err)
			require.Equal(t, 100, records[0].events, "a record counts as a row of its part")
			records[0].fail()
		},
		"report lost alone": func(t *testing.T, a *StatsApp, _ *limitIngest) {
			parts, _, _, _ := a.drainAndEncodeParts(false)
			parts[0].split = true
			halves, err := halve(parts[0], 1)
			require.NoError(t, err)
			halves[0].fail()
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := totalsApp(t)
			lossyWindow(a, 500, floodTsMs)
			lose(t, a, f)
			f.status = nil
			a.flushBatch(0, false)
			got := arrivedReports(t, f.raws())
			require.Len(t, got, 1)
			require.Positive(t, got[0].Undelivered)
			require.Zero(t, got[0].Visitors)
			require.Empty(t, got[0].ToolVersion)
			require.Zero(t, totalsInUse.Load())
			require.Zero(t, requestReserveHeld.Load())
		})
	}
}

// Merged at the bound, a claimed window would hide the older one's loss.
func TestMergedReportsClaimNoTotals(t *testing.T) {
	resetChallengeLoss(t)
	for i := range int64(requestLossMaxPending + 1) {
		addRequestLoss(requestLoss{PS: 42, WindowID: newRequestWindowID(), FirstMs: i, LastMs: i, Sampled: 1, Visitors: 5, ToolVersion: "v1"})
	}
	merged := takeRequestLoss(42)[0]
	require.Equal(t, []uint64{0, 10, 2}, []uint64{merged.Visitors, merged.Undelivered, merged.Sampled})
}

// A window over three clock hours claims nothing. One over two sends what it
// left out for both.
func TestTotalsNameTheirHours(t *testing.T) {
	for hours, want := range map[int64]int{0: 1, 1: 2, 2: 0} {
		a, f := totalsApp(t)
		setMaxVisitors(t, 10)
		start := floodTsMs / hourMs * hourMs
		lossyWindow(a, 500, start)
		a.RecordRequestEvent(servedAt(start + hours*hourMs))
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
		require.EqualValues(t, len(records), arrivedReports(t, f.raws())[0].Visitors)
		for _, r := range wireRows(t, f.raws()) {
			require.Equal(t, arrivedReports(t, f.raws())[0].WindowID, r.WindowID, "also without a claim, as the report may arrive later")
		}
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
	require.Len(t, arrivedRecords(t, f.raws()), int(arrivedReports(t, f.raws())[0].Visitors))

	// No room at all: the window says so by claiming nothing.
	g.reqReserve = 0
	lossyWindow(a, 100, floodTsMs)
	a.flushBatch(0, false)
	reports := arrivedReports(t, f.raws())
	require.Zero(t, reports[len(reports)-1].Visitors)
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
