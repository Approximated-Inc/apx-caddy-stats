package apxstats

import (
	"fmt"
	"hash/maphash"
	"io"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cespare/xxhash/v2"
)

// VisitorTotalsConfig turns the counting of visitors on for windows that
// lose request rows. The words are the app's list of tool user agents and
// the version is what the app calls that list.
type VisitorTotalsConfig struct {
	ToolVersion string   `json:"tool_version"`
	ToolWords   []string `json:"tool_words"`
}

const (
	totalsChunk    = 64
	totalsFoldStep = 64
	// maxErrorPaths is the app's path scan threshold: more never changes a decision.
	maxErrorPaths = 20
	evictLook     = 16
	leftBuckets   = 16_384
	toolSeenMax   = 1024

	// What the memory limits are charged for: the counters of the left out
	// and the known user agents, a visitor with its place in the index, and
	// the paths of one with an error.
	totalsFixedBytes = leftBuckets*8 + 48<<10
	visitorBytes     = 48 + 64
	pathsBytes       = maxErrorPaths * 4
)

// totalsMaxVisitors bounds the visitors that all apps of the process count
// (totalsInUse), and so the records a machine can send.
var (
	totalsMaxVisitors int64 = 32_768
	totalsInUse       atomic.Int64
)

// visitorTotals counts the requests of one flush window per client IP and
// clock hour. The recorder starts it with the first row a window loses, so a
// window that sends every row has none. The app judges a visitor's shares by
// it instead of by the window's rows.
//
// Whatever it can't count exactly makes a visitor look better, never worse. A
// visitor without a record is in left, which the app adds to the innocent
// side of each share.
type visitorTotals struct {
	tool    *toolWords
	seenUA  map[uint64]bool
	seed    maphash.Seed
	index   map[visitorKey]uint32
	entries [][]visitorTotal // pieces of totalsChunk
	n       int
	hand    int          // next entry evict looks at
	left    *visitorLeft // of visitors without a record
	folded  int          // rows of the buffer counted so far

	gov            *memGovernor
	share, reserve int  // bytes held of the governor's budget and of the reserve
	off            bool // no room to start: the window goes without totals
}

type visitorKey struct {
	ip   [16]byte
	hour uint32 // Unix hours
}

type visitorTotal struct {
	key       visitorKey
	origin    uint32 // reached the origin: no exemption, no front proxy, served
	origin4xx uint32
	seen      uint32 // not exempt, any disposition
	tool      uint32 // of seen, those with a tool's user agent or none
	paths     *[maxErrorPaths]uint32
	npaths    uint8 // distinct path buckets of origin4xx, by hash
}

// visitorLeft counts, by hash of the IP, the innocent side of the two shares:
// origin requests without a 4xx, and requests that are no tool's.
type visitorLeft [leftBuckets][2]uint32

// leftIP, "::", is the client IP of the records that carry visitorLeft. A
// request that claims it as its own is counted there.
var leftIP = [16]byte{}

func newVisitorTotals(tool *toolWords, gov *memGovernor) *visitorTotals {
	t := &visitorTotals{tool: tool, gov: gov}
	if t.off = !t.charge(totalsFixedBytes); !t.off {
		t.index, t.seenUA, t.seed = map[visitorKey]uint32{}, map[uint64]bool{}, maphash.MakeSeed()
	}
	return t
}

// charge takes n bytes of the buffers' budget or else of the request reserve,
// of which the rows leave half while visitors are counted.
func (t *visitorTotals) charge(n int) bool {
	switch {
	case t.gov == nil:
	case t.gov.tryReserve(n):
		t.share += n
	case t.gov.takeRequestReserve(n, t.gov.reqReserve):
		t.reserve += n
	default:
		return false
	}
	return true
}

// release gives everything back once the window is encoded or given up.
func (t *visitorTotals) release() {
	if t == nil {
		return
	}
	if t.gov != nil {
		t.gov.release(t.share)
	}
	requestReserveHeld.Add(-int64(t.reserve))
	totalsInUse.Add(-int64(t.n))
	*t = visitorTotals{off: true}
}

// fold counts up to max more of the buffered rows.
func (t *visitorTotals) fold(rows []requestEventRow, max int) {
	for ; max > 0 && t.folded < len(rows) && !t.off; max-- {
		t.add(&rows[t.folded])
		t.folded++
	}
}

func (t *visitorTotals) add(row *requestEventRow) {
	if t.off || row.DefenseExempt {
		return // an exempt request is in no share
	}
	addr, err := netip.ParseAddr(row.ClientIP)
	if err != nil {
		return // the app refuses such a row
	}
	key := visitorKey{ip: addr.As16(), hour: uint32(row.TsUnixMs / 3_600_000)}
	origin := row.FrontProxy == "" && (row.Disposition == dispServed || row.Disposition == dispChallengePassedPrior)
	is4xx := origin && row.Status >= 400 && row.Status < 500
	tool := t.isTool(row.UA)

	var e *visitorTotal
	if key.ip != leftIP {
		e = t.visitor(key, is4xx || tool)
	}
	if e == nil {
		t.leave(key.ip, count(origin && !is4xx), count(!tool))
		return
	}
	e.seen++
	e.origin += count(origin)
	e.tool += count(tool)
	if is4xx {
		e.origin4xx++
		t.addPath(e, pathHash(row.PathBucket))
	}
}

// visitor returns the key's entry, a new one while there is room. Without
// room only a request that speaks against its visitor gets the place of one
// with nothing against it.
func (t *visitorTotals) visitor(key visitorKey, against bool) *visitorTotal {
	if i, ok := t.index[key]; ok {
		return t.at(i)
	}
	i := uint32(t.n)
	if t.grow() {
		t.n++
	} else if !against || t.n == 0 {
		return nil
	} else if i = t.evict(); i == noEntry {
		return nil
	}
	t.index[key] = i
	e := t.at(i)
	*e = visitorTotal{key: key}
	return e
}

func (t *visitorTotals) at(i uint32) *visitorTotal {
	return &t.entries[i/totalsChunk][i%totalsChunk]
}

func (t *visitorTotals) grow() bool {
	if totalsInUse.Add(1) > totalsMaxVisitors {
		totalsInUse.Add(-1)
		return false
	}
	if t.n%totalsChunk == 0 {
		if !t.charge(totalsChunk * visitorBytes) {
			totalsInUse.Add(-1)
			return false
		}
		t.entries = append(t.entries, make([]visitorTotal, totalsChunk))
	}
	return true
}

const noEntry = ^uint32(0)

// evict frees the place of a visitor without an error or a tool request and
// moves its requests into left. It looks at a few places a call.
func (t *visitorTotals) evict() uint32 {
	for range evictLook {
		i := uint32(t.hand % t.n)
		t.hand++
		if e := t.at(i); e.origin4xx == 0 && e.tool == 0 {
			t.leave(e.key.ip, e.origin, e.seen)
			delete(t.index, e.key)
			return i
		}
	}
	return noEntry
}

func (t *visitorTotals) leave(ip [16]byte, other, browser uint32) {
	if t.left == nil {
		t.left = new(visitorLeft)
	}
	b := &t.left[xxhash.Sum64(ip[:])%leftBuckets]
	b[0] += other
	b[1] += browser
}

func (t *visitorTotals) addPath(e *visitorTotal, h uint32) {
	if e.paths == nil {
		if !t.charge(pathsBytes) {
			return // fewer paths only make the visitor look better
		}
		e.paths = new([maxErrorPaths]uint32)
	}
	for _, p := range e.paths[:e.npaths] {
		if p == h {
			return
		}
	}
	if e.npaths < maxErrorPaths {
		e.paths[e.npaths] = h
		e.npaths++
	}
}

// pathHash is ClickHouse's toUInt32(bitAnd(xxHash64(path_bucket), 0xffffffff)):
// the app joins these with the paths of windows it judges by their rows.
func pathHash(bucket string) uint32 { return uint32(xxhash.Sum64String(bucket)) }

func count(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// toolWords are what the app looks for in a user agent, in lower case.
type toolWords struct {
	version string
	words   []string
}

// newToolWords is nil, and nothing is counted, for a list that isn't one. An
// empty word would make every visitor a tool.
func newToolWords(c *VisitorTotalsConfig) *toolWords {
	if c == nil || c.ToolVersion == "" || len(c.ToolWords) == 0 {
		return nil
	}
	for _, w := range c.ToolWords {
		if w == "" {
			return nil
		}
	}
	return &toolWords{version: c.ToolVersion, words: c.ToolWords}
}

// isTool keeps its answers for the user agents seen first. They are keyed by
// a hash with a seed of its own, so no visitor can choose a text that takes
// another one's answer.
func (t *visitorTotals) isTool(ua string) bool {
	if ua == "" {
		return true
	}
	h := maphash.String(t.seed, ua)
	v, ok := t.seenUA[h]
	if !ok {
		if v = t.tool.match(ua); len(t.seenUA) < toolSeenMax {
			t.seenUA[h] = v
		}
	}
	return v
}

func (w *toolWords) match(ua string) bool {
	var buf [requestEventUAMaxBytes]byte
	low := append(buf[:0], ua...)
	for i, c := range low { // ASCII only, as ClickHouse's lower()
		if c >= 'A' && c <= 'Z' {
			low[i] = c + 'a' - 'A'
		}
	}
	s := string(low)
	for _, word := range w.words {
		if strings.Contains(s, word) {
			return true
		}
	}
	return false
}

// claimTotals states in the window's report how many records it sends. The
// app judges by them only if all of them arrive. Records name their hour, but
// what was left out doesn't, so it is sent for each hour of the window. A
// window over more than two (a clock that jumped) claims nothing.
func (l *requestLoss) claimTotals(rows []requestEventRow) {
	t := l.totals
	if t == nil {
		return
	}
	t.fold(rows, len(rows))
	if t.off || t.n == 0 || l.lastHour()-l.firstHour() > 1 {
		return
	}
	l.Visitors, l.ToolVersion = uint64(t.n), t.tool.version
	if t.left != nil {
		l.Visitors += uint64(l.lastHour() - l.firstHour() + 1)
	}
}

func (l *requestLoss) firstHour() int64 { return l.FirstMs / 3_600_000 }
func (l *requestLoss) lastHour() int64  { return l.LastMs / 3_600_000 }

// dropTotals withdraws the claim: some of the records it counts are lost.
func (l *requestLoss) dropTotals() {
	l.Undelivered += l.Visitors
	l.Visitors, l.ToolVersion, l.totals = 0, "", nil
}

// processMark starts every window name of this process while visitors are
// counted. Two on one machine tell the app that a process ended, and maybe
// without its last report.
var processMark = fmt.Sprintf("%08x-", rand.Uint32())

// rowWindow is the window_id of the window's rows. With the setting on each
// row has one: the window's own if it lost any, so that the app waits for the
// report and doesn't count rows and records both, else the bare processMark.
// A row without is from an image or config that may leave rows out unsaid, and
// the app then uses no totals.
func (l *requestLoss) rowWindow() string {
	switch {
	case !l.counted:
		return ""
	case l.lost() > 0:
		return l.WindowID
	default:
		return processMark
	}
}

// encodeVisitorTotals writes a claimed window's `visitor_total` NDJSON lines:
// one per visitor and hour, then one per hour, for the client IP "::", with
// what was left out.
func encodeVisitorTotals(w io.Writer, l requestLoss) error {
	if l.Visitors == 0 {
		return nil
	}
	t := l.totals
	b := make([]byte, 0, 512)
	start := func(hour int64, ip netip.Addr) {
		b = append(b[:0], `{"_type":"visitor_total","proxy_server_id":`...)
		b = strconv.AppendUint(b, uint64(l.PS), 10)
		b = append(b, `,"window_id":"`...)
		b = append(b, l.WindowID...)
		b = append(b, `","hour":`...)
		b = strconv.AppendInt(b, hour, 10)
		b = append(b, `,"client_ip":"`...)
		b = append(ip.AppendTo(b), '"')
	}
	numbers := func(key string, n int, at func(int) uint32) {
		b = append(append(append(b, `,"`...), key...), `":[`...)
		for i := range n {
			if i > 0 {
				b = append(b, ',')
			}
			b = strconv.AppendUint(b, uint64(at(i)), 10)
		}
		b = append(b, ']')
	}
	end := func() error {
		b = append(b, "}\n"...)
		_, err := w.Write(b)
		return err
	}
	for i := range t.n {
		e := t.at(uint32(i))
		start(int64(e.key.hour), netip.AddrFrom16(e.key.ip).Unmap())
		for j, v := range [...]uint32{e.origin, e.origin4xx, e.seen, e.tool} {
			b = append(b, [...]string{`,"origin":`, `,"origin_4xx":`, `,"seen":`, `,"tool":`}[j]...)
			b = strconv.AppendUint(b, uint64(v), 10)
		}
		if e.npaths > 0 {
			numbers("paths", int(e.npaths), func(i int) uint32 { return e.paths[i] })
		}
		if err := end(); err != nil {
			return err
		}
	}
	if t.left == nil {
		return nil
	}
	for hour := l.firstHour(); hour <= l.lastHour(); hour++ {
		start(hour, netip.AddrFrom16(leftIP))
		numbers("left_other", leftBuckets, func(i int) uint32 { return t.left[i][0] })
		numbers("left_browser", leftBuckets, func(i int) uint32 { return t.left[i][1] })
		if err := end(); err != nil {
			return err
		}
	}
	return nil
}
