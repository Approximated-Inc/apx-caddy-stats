package apxstats

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/stretchr/testify/require"
)

func init() {
	caddy.RegisterModule(&reloadTestApp{})
	caddy.RegisterModule(&reloadTestByte{})
	caddy.RegisterModule(&reloadTestLoader{})
}

// Without Context.OnActive an app takes the detections when its config is read, as it always did.
var _, hasHook = any(caddy.Context{}).(interface{ OnActive(func()) })

func needsHook(t *testing.T) {
	t.Helper()
	if !hasHook {
		t.Skip("this Caddy has no Context.OnActive")
	}
}

// reloadTestApp notes the stats app of each config that is read, and can fail at its start.
type reloadTestApp struct{}

var (
	reloadStats *StatsApp    // of the last config that was read
	reloadStart func() error // the start of this app
	reloadRead  error        // why the config can't be read
)

func (*reloadTestApp) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "apx_test_reload", New: func() caddy.Module { return new(reloadTestApp) }}
}

func (*reloadTestApp) Provision(ctx caddy.Context) error {
	app, err := ctx.App("apx_stats")
	if err != nil {
		return err
	}
	reloadStats = app.(*StatsApp)
	return reloadRead
}

func (*reloadTestApp) Start() error {
	if reloadStart != nil {
		return reloadStart()
	}
	return nil
}
func (*reloadTestApp) Stop() error { return nil }

// reloadTestByte waits for the connection's first byte and answers with it, as matching waits for
// a ClientHello.
type reloadTestByte struct{}

var reloadConns atomic.Int64 // how many it has seen

func (*reloadTestByte) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "layer4.handlers.apx_test_byte", New: func() caddy.Module { return new(reloadTestByte) }}
}

func (*reloadTestByte) Handle(cx *layer4.Connection, next layer4.Handler) error {
	reloadConns.Add(1)
	b := make([]byte, 1)
	if _, err := io.ReadFull(cx, b); err != nil {
		return err
	}
	if err := next.Handle(cx); err != nil {
		return err
	}
	_, err := cx.Write(b)
	return err
}

// reloadTestLoader makes a config fail after its start, once the test says so.
type reloadTestLoader struct{}

var reloadIn, reloadOut = make(chan struct{}), make(chan struct{})

func (*reloadTestLoader) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.config_loaders.apx_test_fails", New: func() caddy.Module { return new(reloadTestLoader) }}
}

func (*reloadTestLoader) LoadConfig(caddy.Context) ([]byte, error) {
	reloadIn <- struct{}{}
	<-reloadOut
	return nil, errors.New("too late")
}

// reloadConfig has layer 4 on addr and delivers to url.
func reloadConfig(url, addr, admin string) []byte {
	return fmt.Appendf(nil, `{"admin":{"disabled":true,"config":{"persist":false%s}},"apps":{"apx_test_reload":{},
		"apx_stats":{"proxy_server_id":1,"hash_salt":"salt","ingest":{"url":%q,"auth_token":"fake","flush_interval_ms":50}},
		"layer4":{"servers":{"s":{"listen":[%q],"routes":[{"handle":[{"handler":"apx_test_byte"},{"handler":"apx_l4_block_stats","reason":"ip"}]}]}}}}}`, admin, url, addr)
}

const reloadHolds = `,"load":{"module":"apx_test_fails"}`

// reloadIngest is a server that configs deliver to, and what has arrived there.
type reloadIngest struct {
	url   string
	posts func() []capturedPost
}

func newReloadIngest(t *testing.T) reloadIngest {
	t.Helper()
	srv, posts := captureServer(t, http.StatusOK)
	t.Cleanup(srv.Close)
	return reloadIngest{srv.URL, posts}
}

func (i reloadIngest) count(is func(row map[string]any) int) (n int) {
	for _, p := range i.posts() {
		for _, row := range p.rows {
			n += is(row)
		}
	}
	return n
}

func (i reloadIngest) conns() int {
	return i.count(func(row map[string]any) int {
		if row["_type"] == "l4_block" {
			return int(row["connection_count"].(float64))
		}
		return 0
	})
}

func (i reloadIngest) detections(id string) int {
	return i.count(func(row map[string]any) int {
		if row["_type"] == "coraza_detection" && row["tx_id"] == id {
			return 1
		}
		return 0
	})
}

// reloadDial returns once layer 4 has the connection and waits for its first byte.
func reloadDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	n := reloadConns.Load()
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	require.Eventually(t, func() bool { return reloadConns.Load() > n }, 10*time.Second, time.Millisecond)
	return c
}

func reloadFinish(t *testing.T, c net.Conn) {
	t.Helper()
	_, err := c.Write([]byte{1})
	require.NoError(t, err)
	_, err = io.ReadFull(c, make([]byte, 1))
	require.NoError(t, err)
	require.NoError(t, c.Close())
}

// testAudit is an audit log with one finding. The writer calls during while it reads it.
type testAudit struct {
	plugintypes.AuditLog
	id     string
	during func()
}

type (
	testAuditTx struct {
		plugintypes.AuditLogTransaction
		id string
	}
	testAuditMessage struct{ plugintypes.AuditLogMessage }
	testAuditData    struct {
		plugintypes.AuditLogMessageData
	}
)

func (a testAudit) Transaction() plugintypes.AuditLogTransaction { return testAuditTx{id: a.id} }
func (a testAudit) Messages() []plugintypes.AuditLogMessage {
	if a.during != nil {
		a.during()
	}
	return []plugintypes.AuditLogMessage{testAuditMessage{}}
}

func (testAuditTx) UnixTimestamp() int64                            { return time.Now().UnixNano() }
func (t testAuditTx) ID() string                                    { return t.id }
func (testAuditTx) ServerID() string                                { return "x.test" }
func (testAuditTx) IsInterrupted() bool                             { return false }
func (testAuditTx) ClientIP() string                                { return "192.0.2.1" }
func (testAuditTx) Request() plugintypes.AuditLogTransactionRequest { return nil }
func (testAuditTx) Producer() plugintypes.AuditLogTransactionProducer {
	return nil
}
func (testAuditMessage) Data() plugintypes.AuditLogMessageData { return testAuditData{} }
func (testAuditData) ID() int                                  { return 941100 }
func (testAuditData) Severity() types.RuleSeverity             { return types.RuleSeverityCritical }
func (testAuditData) Msg() string                              { return "m" }
func (testAuditData) Data() string                             { return "d" }
func (testAuditData) Tags() []string                           { return nil }

func detect(t *testing.T, id string, during func()) {
	t.Helper()
	require.NoError(t, (&corazaAuditWriter{}).Write(testAudit{id: id, during: during}))
}

func arrives(t *testing.T, what string, is func() bool) {
	t.Helper()
	require.Eventually(t, is, 10*time.Second, 5*time.Millisecond, what)
}

// Layer 4 can have connections after its config's stats app has stopped. Each is recorded, by the
// app that serves, also after configs that were thrown away.
func TestL4RecordsAfterTheirAppHasStopped(t *testing.T) {
	needsHook(t)
	in := newReloadIngest(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	addr := freeLoopbackAddr(t)
	require.NoError(t, caddy.Load(reloadConfig(in.url, addr, ""), true))
	var open []net.Conn
	for range 10 {
		reloadFinish(t, reloadDial(t, addr))
		open = append(open, reloadDial(t, addr))
	}
	require.NoError(t, caddy.Load(reloadConfig(in.url, addr, ""), true))
	for _, c := range open {
		reloadFinish(t, c)
	}
	arrives(t, "connections that outlived their config", func() bool { return in.conns() == 20 })

	for range 3 {
		require.ErrorContains(t, caddy.Load(reloadConfig(in.url, addr, `,"load":{"module":"apx_no_such_loader"}`), true), "apx_no_such_loader")
	}
	for range 60 {
		reloadFinish(t, reloadDial(t, addr))
	}
	arrives(t, "after configs that were thrown away", func() bool { return in.conns() == 80 })
	require.NoError(t, caddy.Stop())
	require.Never(t, func() bool { return in.conns() != 80 }, 100*time.Millisecond, 10*time.Millisecond)
}

// While a config serves already and is refused then, what belongs to the others goes to the one
// that was accepted.
func TestRecordsWhileAnotherConfigStarts(t *testing.T) {
	needsHook(t)
	a, b, c := newReloadIngest(t), newReloadIngest(t), newReloadIngest(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	first := freeLoopbackAddr(t)
	require.NoError(t, caddy.Load(reloadConfig(a.url, first, ""), true))
	old := reloadDial(t, first)
	require.NoError(t, caddy.Load(reloadConfig(b.url, freeLoopbackAddr(t), ""), true))
	last := freeLoopbackAddr(t)
	done := make(chan error)
	go func() { done <- caddy.Load(reloadConfig(c.url, last, reloadHolds), true) }()
	<-reloadIn
	reloadFinish(t, old)
	detect(t, "while it starts", nil)
	own := reloadDial(t, last)
	reloadFinish(t, own)
	late := reloadDial(t, last)
	arrives(t, "in the accepted config", func() bool { return b.conns() == 1 && b.detections("while it starts") == 1 })
	reloadOut <- struct{}{}
	require.ErrorContains(t, <-done, "too late")
	reloadFinish(t, late)
	detect(t, "afterwards", nil)
	arrives(t, "after it was refused", func() bool { return b.conns() == 2 && b.detections("afterwards") == 1 })
	require.Equal(t, 1, c.conns(), "the refused config delivers what it finished itself")
	require.Zero(t, a.conns()+a.detections("while it starts")+c.detections("while it starts")+c.detections("afterwards"))
}

// The losses and node states that wait in the process are delivered by the config that serves. One
// that is refused in the end, here after its first deliveries, doesn't take them to its own ingest.
func TestSharedListsWhileAnotherConfigStarts(t *testing.T) {
	needsHook(t)
	in, refused, next := newReloadIngest(t), newReloadIngest(t), newReloadIngest(t)
	reset := func() {
		takeChallengeLoss(1)
		takeRequestLoss(1)
		nodeStates.reset()
	}
	reset()
	interval := overloadSampleInterval
	overloadSampleInterval = time.Hour
	t.Cleanup(func() { _ = caddy.Stop(); reset(); overloadSampleInterval = interval })
	// Without overload control its sampler empties the node states.
	config := func(url, addr, admin string) []byte {
		return bytes.Replace(reloadConfig(url, addr, admin), []byte(`"hash_salt":"salt"`), []byte(`"hash_salt":"salt","overload":{"waf":"observe"}`), 1)
	}
	add := func(id string) {
		now := time.Now()
		addChallengeLoss(1, uint32(now.Unix()/60), 1)
		addRequestLoss(requestLoss{PS: 1, MachineID: "m", WindowID: id, FirstMs: now.UnixMilli(), LastMs: now.UnixMilli(), Undelivered: 1})
		nodeStates.mu.Lock()
		nodeStates.ready = append(nodeStates.ready, nodeStateMinute{ts: uint32(now.Unix() / 60), levelMax: 1})
		nodeStates.mu.Unlock()
	}
	have := func(n int, ingests ...reloadIngest) func() bool {
		return func() bool {
			for _, kind := range []any{"challenge_loss", "request_loss", "node_state"} {
				got := 0
				for _, i := range ingests {
					got += i.count(func(row map[string]any) int {
						if row["_type"] == kind && row["level_max"] != 0.0 { // not the sampler's own
							return 1
						}
						return 0
					})
				}
				if got != n {
					return false
				}
			}
			return true
		}
	}
	slow := bytes.Replace(config(in.url, freeLoopbackAddr(t), ""), []byte(`"flush_interval_ms":50`), []byte(`"flush_interval_ms":3600000`), 1)
	require.NoError(t, caddy.Load(slow, true))

	addr := freeLoopbackAddr(t)
	done := make(chan error)
	go func() { done <- caddy.Load(config(refused.url, addr, reloadHolds), true) }()
	<-reloadIn
	add("1111111111111111")
	reloadFinish(t, reloadDial(t, addr))
	arrives(t, "what is its own", func() bool { return refused.conns() == 1 })
	reloadOut <- struct{}{}
	require.ErrorContains(t, <-done, "too late")
	require.True(t, have(0, refused)(), "the refused config has delivered some")

	// The one that served and the next share them, for the old one delivers for some time still.
	require.NoError(t, caddy.Load(config(next.url, freeLoopbackAddr(t), ""), true))
	arrives(t, "those from before", have(1, in, next))
	add("2222222222222222")
	arrives(t, "those that came since", have(2, in, next))
	require.True(t, have(0, refused)(), "the refused config has delivered some")
}

// Layer 4 can start before the stats app, and the config fail in between. A connection that it has
// accepted is recorded by the app that serves, whenever it ends.
func TestL4RecordsOfAnAppThatNeverStarted(t *testing.T) {
	needsHook(t)
	in, refused := newReloadIngest(t), newReloadIngest(t)
	t.Cleanup(func() { _ = caddy.Stop(); reloadStart = nil })
	require.NoError(t, caddy.Load(reloadConfig(in.url, freeLoopbackAddr(t), ""), true))
	addr := freeLoopbackAddr(t)
	var open []net.Conn
	want := 0
	reloadStart = func() error {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			if !reloadStats.started.Load() { // layer 4 has started, and it hasn't
				reloadFinish(t, reloadDial(t, addr))
				want++
				open = append(open, reloadDial(t, addr))
			}
		}
		return errors.New("refused at its start")
	}
	for try := 0; len(open) < 3; try++ { // Caddy starts apps in random order, and this one comes once in about 70 tries
		require.Less(t, try, 5000)
		require.ErrorContains(t, caddy.Load(reloadConfig(refused.url, addr, ""), true), "refused at its start")
	}
	for _, c := range open {
		reloadFinish(t, c)
		want++
	}
	arrives(t, "all of them", func() bool { return in.conns() == want })
	require.Zero(t, refused.conns())
}

// The writer can have a request in hand when its app makes the last delivery.
func TestDetectionDuringReload(t *testing.T) {
	needsHook(t)
	a, b := newReloadIngest(t), newReloadIngest(t)
	t.Cleanup(func() { _ = caddy.Stop() })
	require.NoError(t, caddy.Load(reloadConfig(a.url, freeLoopbackAddr(t), ""), true))
	old := reloadStats
	detect(t, "slow", func() {
		require.NoError(t, caddy.Load(reloadConfig(b.url, freeLoopbackAddr(t), ""), true))
		old.wg.Wait() // its loops have ended, and with them its last delivery
	})
	arrives(t, "at the new one", func() bool { return b.detections("slow") == 1 })
	require.Zero(t, a.detections("slow"))
}

// The last delivery waits for a record that is being written, and has all of it. The next one goes
// to the app that serves, or nowhere if there is none.
func TestLastDeliveryAndRecords(t *testing.T) {
	first, second := newReloadIngest(t), newReloadIngest(t)
	start := func(in reloadIngest) *StatsApp {
		a := newTestApp(t, in.url, "k")
		a.cfg.flushInterval = time.Hour
		a.cfg.l4SniMaxKeys, a.cfg.fingerprintMaxKeys, a.cfg.fingerprintIpMaxKeys = 100, 100, 100
		a.cfg.corazaMaxEvents = 1_000_000
		a.fpMap, a.fpIpMap = make(map[fingerprintKey]*fingerprintCounter), make(map[fingerprintIpKey]*fingerprintCounter)
		a.initL4IpState()
		require.NoError(t, a.Start())
		return a
	}
	sum := func(in reloadIngest, kind string) int {
		return in.count(func(row map[string]any) int {
			if row["_type"] == kind {
				if n, ok := row["connection_count"].(float64); ok {
					return int(n)
				}
				return 1
			}
			return 0
		})
	}
	original := corazaApp.Load()
	defer corazaApp.Store(original)

	old := start(first)
	corazaApp.Store(old)
	var wg sync.WaitGroup
	var each atomic.Int64
	halfway, stopped := make(chan struct{}), make(chan struct{})
	const visitors, rounds = 8, 1500
	for range visitors {
		conn := newTestConn(t, "192.0.2.1:1", map[string]any{TLSJA3Var: "a3", TLSJA4Var: "a4"})
		wg.Go(func() {
			for i := range rounds {
				if i == rounds-1 {
					<-stopped // some come afterwards in any case
				}
				_ = (&FingerprintHandler{app: old}).Handle(conn, &fakeNext{})
				_ = (&L4Handler{app: old}).Handle(conn, &fakeNext{})
				_ = (&L4BlockHandler{Reason: "ip", app: old}).Handle(conn, &fakeNext{})
				_ = (&corazaAuditWriter{}).Write(testAudit{id: "x"})
				if each.Add(1) == visitors*rounds/3 {
					close(halfway)
				}
			}
		})
	}
	<-halfway
	live := start(second)
	corazaApp.Store(live) // as when its config is accepted, before the old one stops
	err := old.Stop()
	close(stopped)
	require.NoError(t, err)
	wg.Wait()
	require.NoError(t, live.Stop())
	arrives(t, "both", func() bool {
		return sum(first, "l4_block")+sum(second, "l4_block") == visitors*rounds && sum(first, "l4_sni") == sum(first, "l4_ip_prefix")
	})
	for _, kind := range []string{"l4_block", "l4_sni", "l4_ip_prefix", "l4_fingerprint", "l4_fingerprint_ip", "coraza_detection"} {
		a, b := sum(first, kind), sum(second, kind)
		if a+b != visitors*rounds || a == 0 || b == 0 {
			t.Errorf("%s: %d and %d, wanted %d together", kind, a, b, visitors*rounds)
		}
	}
	require.Equal(t, sum(first, "l4_sni"), sum(first, "l4_ip_prefix"), "the name and the address of a connection go to one app")
	require.Nil(t, old.receiver(), "nobody is left")
	require.NoError(t, (&L4Handler{app: old}).Handle(newTestConn(t, "192.0.2.1:1", nil), &fakeNext{}))
}

// An app takes records until its last delivery collects them, also when it has been told to stop
// and no other app serves, as when the process ends.
func TestRecordsUntilTheLastDelivery(t *testing.T) {
	in := newReloadIngest(t)
	a := newTestApp(t, in.url, "k")
	a.cfg.flushInterval = time.Hour
	a.cfg.l4SniMaxKeys = 100
	a.initL4IpState()
	original := corazaApp.Load()
	corazaApp.Store(a)
	defer corazaApp.Store(original)
	require.NoError(t, a.Start())
	block := func() {
		_ = (&L4BlockHandler{Reason: "ip", app: a}).Handle(newTestConn(t, "192.0.2.1:1", nil), &fakeNext{})
	}
	testHookFinalDrain = block
	defer func() { testHookFinalDrain = nil }()
	block()
	require.NoError(t, a.Stop())
	arrives(t, "both records", func() bool {
		return in.count(func(row map[string]any) int {
			if row["_type"] == "l4_block" {
				return int(row["connection_count"].(float64))
			}
			return 0
		}) == 2
	})
	require.Nil(t, a.receiver(), "after it nobody takes them")
}

// The first config serves while it starts, and nobody else takes its detections.
func TestDetectionWhileTheFirstConfigStarts(t *testing.T) {
	in := newReloadIngest(t)
	original := corazaApp.Load()
	corazaApp.Store(nil)
	reloadStart = func() error { detect(t, "early", nil); return nil }
	t.Cleanup(func() { _ = caddy.Stop(); reloadStart = nil; corazaApp.Store(original) })
	require.NoError(t, caddy.Load(reloadConfig(in.url, freeLoopbackAddr(t), ""), true))
	arrives(t, "in its app", func() bool { return in.detections("early") == 1 })
}

// The first config takes detections before it is accepted. If it can't even be read, nobody does.
func TestFirstConfigCantBeRead(t *testing.T) {
	original := corazaApp.Load()
	corazaApp.Store(nil)
	reloadRead = errors.New("can't be read")
	defer func() { reloadRead = nil; corazaApp.Store(original) }()
	require.ErrorContains(t, caddy.Load(reloadConfig("http://127.0.0.1:1", freeLoopbackAddr(t), ""), true), "can't be read")
	require.Nil(t, corazaApp.Load(), "it takes the detections")
	require.Nil(t, reloadStats.receiver(), "it takes layer 4 records")
}

// A record that meets its app's last delivery goes to the next app, also when it came before that
// one served.
func TestRecordDuringTheSwitch(t *testing.T) {
	original := corazaApp.Load()
	defer corazaApp.Store(original)
	conn := newTestConn(t, "192.0.2.1:1", nil)
	for name, record := range map[string]func(*StatsApp) error{
		"detection": func(*StatsApp) error { return (&corazaAuditWriter{}).Write(testAudit{id: "x"}) },
		"layer 4":   func(a *StatsApp) error { return (&L4Handler{app: a}).Handle(conn, &fakeNext{}) },
	} {
		old, next := newTestApp(t, "http://127.0.0.1:1", "k"), newTestApp(t, "http://127.0.0.1:1", "k")
		next.cfg.l4SniMaxKeys = 100
		next.initL4IpState()
		corazaApp.Store(old)
		done := make(chan error, 1)
		old.intake.Lock()
		go func() { done <- record(old) }()
		arrives(t, name+" that waits for the old app", func() bool {
			buf := make([]byte, 1<<20)
			for _, g := range bytes.Split(buf[:runtime.Stack(buf, true)], []byte("\n\n")) {
				if bytes.Contains(g, []byte("[sync.RWMutex.RLock")) && bytes.Contains(g, []byte(").receiver(")) {
					return true
				}
			}
			return false
		})
		corazaApp.Store(next)
		old.intakeClosed = true
		old.intake.Unlock()
		require.NoError(t, <-done)
		require.Equal(t, 1, len(next.corazaEvents)+len(next.l4SniMap), name)
	}
}

// The last delivery can't begin between the choice of the app and the detection in its buffer.
func TestDetectionHoldsTheIntake(t *testing.T) {
	a := newTestApp(t, "http://127.0.0.1:1", "k")
	original := corazaApp.Load()
	corazaApp.Store(a)
	defer corazaApp.Store(original)
	a.corazaMu.Lock()
	done := make(chan error)
	go func() { done <- (&corazaAuditWriter{}).Write(testAudit{id: "x"}) }()
	arrives(t, "a writer that holds it", func() bool {
		free := a.intake.TryLock()
		if free {
			a.intake.Unlock()
		}
		return !free
	})
	a.corazaMu.Unlock()
	require.NoError(t, <-done)
	require.True(t, a.intake.TryLock())
	a.intake.Unlock()
}

// The last delivery can't begin between the name and the address of a connection.
func TestNameAndAddressTogether(t *testing.T) {
	a := newTestApp(t, "http://127.0.0.1:1", "k")
	a.cfg.l4SniMaxKeys = 100
	a.initL4IpState()
	original := corazaApp.Load()
	corazaApp.Store(a)
	defer corazaApp.Store(original)
	conn := newTestConn(t, "192.0.2.1:1", nil)
	handled, closed := make(chan error), make(chan struct{})
	a.l4SniMu.Lock()
	go func() { handled <- (&L4Handler{app: a}).Handle(conn, &fakeNext{}) }()
	arrives(t, "a connection that holds the intake", func() bool {
		free := a.intake.TryLock()
		if free {
			a.intake.Unlock()
		}
		return !free
	})
	go func() { a.closeIntake(); close(closed) }()
	arrives(t, "a last delivery that waits", func() bool { // from then on nobody else gets the intake
		free := a.intake.TryRLock()
		if free {
			a.intake.RUnlock()
		}
		return !free
	})
	a.l4SniMu.Unlock()
	require.NoError(t, <-handled)
	<-closed
	require.Len(t, a.l4SniSnapshot(), 1)
	require.NotEmpty(t, a.l4IpPrefix, "the address")
}
