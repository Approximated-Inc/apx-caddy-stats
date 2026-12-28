package apxstats

import (
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// corazaVhostHeader is the request header the Phoenix config-gen injects
// (set/overwrite) on every request so the WAF audit log can carry the
// vhost id. Compared case-insensitively — Coraza lowercases header keys
// internally, but we don't want to depend on that.
const corazaVhostHeader = "X-Apx-Vhost-Id"

// Only sanitized chains carry this server-controlled WAF component signature.
const corazaHeaderExemptionSignature = "APX_HEADER_EXEMPT_TELEMETRY/1"

// corazaApp is the single live StatsApp the audit-log writer hands
// detections to. RegisterAuditLogWriter is a GLOBAL factory with no app
// handle, so the app of the config that serves is published here: once Caddy
// has accepted the config, or, on a Caddy that doesn't tell, at Provision. Stop
// clears it. The writer no-ops if nil (unprovisioned / shutting down).
var corazaApp atomic.Pointer[StatsApp]

// receiver returns the app that takes a's detections and layer 4 records now,
// with its intake held: the caller writes them and calls intake.RUnlock. A
// connection can outlive its config, and layer 4 can start before a does in a
// config that is refused then. So before a has started and after its last
// delivery they go to the app that serves. nil means there is none.
func (a *StatsApp) receiver() *StatsApp {
	for {
		a.intake.RLock()
		live := corazaApp.Load() // under the lock: a closed app has been replaced by now, or nobody follows
		if !a.intakeClosed && (a.started.Load() || live == nil || live == a) {
			return a
		}
		a.intake.RUnlock()
		if live == nil || live == a {
			return nil
		}
		a = live
	}
}

// closeIntake returns once no record is being written any more.
func (a *StatsApp) closeIntake() {
	a.intake.Lock()
	a.intakeClosed = true
	a.intake.Unlock()
}

// corazaAuditWriter implements plugintypes.AuditLogWriter. Selected by
// the Coraza/Caddy directive `SecAuditLogType apx_stats` (emitted by the
// Phoenix config-gen). coraza-caddy fires ProcessLogging() in a defer on
// every transaction — including blocked ones — so Write runs for every
// request that matched at least one rule.
type corazaAuditWriter struct{}

// Init is a no-op — this writer needs no file/dir/formatter setup; it
// ships through the in-process apx_stats app.
func (*corazaAuditWriter) Init(plugintypes.AuditLogConfig) error { return nil }

// Close is a no-op — the apx_stats app owns the flush goroutine and HTTP
// client lifecycle; the writer holds no resources of its own.
func (*corazaAuditWriter) Close() error { return nil }

// Minimal structural views of the coraza audit-log interfaces, declaring
// ONLY the methods the writer reads. plugintypes.AuditLog and its kin
// satisfy these structurally (Go interface satisfaction is by method set),
// so Write accepts the real plugintypes.AuditLog while buildCorazaEvents
// — and the tests — work against these narrow views. This is required
// because the real plugintypes.AuditLogTransactionRequest.Args() returns
// *collections.ConcatKeyed, an unexported internal type that's unnameable
// from this package, so an external fake can't implement the full
// interface. The views sidestep that by not declaring Args() at all.
type (
	corazaAuditView interface {
		Transaction() corazaTxView
		Messages() []corazaMsgView
	}
	corazaTxView interface {
		UnixTimestamp() int64
		ID() string
		ServerID() string
		IsInterrupted() bool
		ClientIP() string
		Request() corazaReqView
		Producer() corazaProducerView
	}
	corazaProducerView interface {
		Rulesets() []string
	}
	corazaReqView interface {
		Method() string
		URI() string
		Headers() map[string][]string
	}
	corazaMsgView interface {
		Data() corazaMsgDataView
	}
	corazaMsgDataView interface {
		ID() int
		Severity() types.RuleSeverity
		Msg() string
		Data() string
		Tags() []string
	}
)

// --- adapters wrapping the real plugintypes.* into the narrow views ---

type auditLogAdapter struct{ al plugintypes.AuditLog }

func (a auditLogAdapter) Transaction() corazaTxView {
	tx := a.al.Transaction()
	if tx == nil {
		return nil
	}
	return txAdapter{tx}
}

func (a auditLogAdapter) Messages() []corazaMsgView {
	msgs := a.al.Messages()
	if len(msgs) == 0 {
		return nil
	}
	out := make([]corazaMsgView, 0, len(msgs))
	for _, m := range msgs {
		if m == nil {
			out = append(out, nil)
			continue
		}
		out = append(out, msgAdapter{m})
	}
	return out
}

type txAdapter struct {
	tx plugintypes.AuditLogTransaction
}

func (t txAdapter) UnixTimestamp() int64 { return t.tx.UnixTimestamp() }
func (t txAdapter) ID() string           { return t.tx.ID() }
func (t txAdapter) ServerID() string     { return t.tx.ServerID() }
func (t txAdapter) IsInterrupted() bool  { return t.tx.IsInterrupted() }
func (t txAdapter) ClientIP() string     { return t.tx.ClientIP() }
func (t txAdapter) Request() corazaReqView {
	req := t.tx.Request()
	if req == nil {
		return nil
	}
	return reqAdapter{req}
}

func (t txAdapter) Producer() corazaProducerView {
	producer := t.tx.Producer()
	if producer == nil {
		return nil
	}
	return producer
}

type reqAdapter struct {
	req plugintypes.AuditLogTransactionRequest
}

func (r reqAdapter) Method() string               { return r.req.Method() }
func (r reqAdapter) URI() string                  { return r.req.URI() }
func (r reqAdapter) Headers() map[string][]string { return r.req.Headers() }

type msgAdapter struct{ msg plugintypes.AuditLogMessage }

func (m msgAdapter) Data() corazaMsgDataView {
	d := m.msg.Data()
	if d == nil {
		return nil
	}
	return d // *internal data implements the narrow view structurally
}

// Write receives the full structured detection for one transaction and
// appends ONE raw event per fired rule (al.Messages()) to the app's
// capped detection slice. No-ops if the app pointer is nil. Adapts the
// real plugintypes.AuditLog into the narrow views via auditLogAdapter.
func (*corazaAuditWriter) Write(al plugintypes.AuditLog) error {
	app := corazaApp.Load()
	if app == nil || al == nil {
		return nil
	}
	events := buildCorazaEvents(auditLogAdapter{al})
	if app = app.receiver(); app == nil {
		return nil
	}
	defer app.intake.RUnlock()
	for _, ev := range events {
		app.RecordCorazaDetection(ev)
	}
	return nil
}

// buildCorazaEvents extracts one corazaDetection per fired rule from an
// audit log view. Pure (no app handle, no side effects) so it can be
// tested in isolation. Returns nil for a nil/empty/transaction-less log.
func buildCorazaEvents(al corazaAuditView) []corazaDetection {
	if al == nil {
		return nil
	}
	tx := al.Transaction()
	if tx == nil {
		return nil
	}

	tsSec := corazaUnixNanoToSec(tx.UnixTimestamp())
	wasBlocked := tx.IsInterrupted()
	txID := tx.ID() // coraza-generated random id — fresh, bounded; safe to retain
	// Width-cap AND clone attacker-controlled fields BEFORE buffering —
	// the Go buffer holds events raw until flush (Phoenix re-caps on
	// ingest, but that's too late for this machine's RAM). ownedTruncate
	// (not truncateBytes) because these arrive as slices of larger
	// request-owned backings: Method is request_line[:i] on HTTP/1.1,
	// ServerID is a SplitHostPort slice of req.Host, MatchData can be a
	// substring of a parsed buffer. An under-cap copy-free passthrough
	// would pin the whole parent (~1MB under a flood) while the governor
	// counts only the short length.
	host := ownedTruncate(tx.ServerID(), corazaRequestHostMaxBytes)
	clientIP := strings.Clone(tx.ClientIP())

	var method, uri string
	var vhostID uint32
	var defenseExempt bool
	var evidence defenseEvidence
	v2 := corazaTransactionEvidenceVersion(tx)
	privacyVersion := corazaTransactionManagedPrivacyVersion(tx)
	// A transaction the connector bound ran under managed Header privacy even
	// when its audit log omitted part H (no producer proof): fail closed.
	privacyState, bound := corazaPrivacyRegistry.lookup(txID)
	private := privacyVersion != 0 || bound
	if req := tx.Request(); req != nil {
		method = ownedTruncate(req.Method(), corazaRequestMethodMaxBytes)
		uri = req.URI()
		if private {
			uri = privateCorazaURI(privacyState, privacyVersion, uri)
		}
		uri = ownedTruncate(uri, corazaRequestURIMaxBytes)
		vhostID = corazaVhostIDFromHeaders(req.Headers())
		if v2 == 2 {
			evidence, _ = defenseEvidenceFromHeaders(req.Headers())
		} else if v2 == 0 {
			defenseExempt = corazaTransactionSupportsExemption(tx) && corazaDefenseExemptFromHeaders(req.Headers())
		}
	}

	msgs := al.Messages()
	if len(msgs) == 0 {
		return nil
	}
	out := make([]corazaDetection, 0, len(msgs))
	for _, msg := range msgs {
		if msg == nil {
			continue
		}
		d := msg.Data()
		if d == nil {
			continue
		}
		message, data := d.Msg(), d.Data()
		if private {
			message, data = privateCorazaText(privacyState, privacyVersion, message), privateCorazaText(privacyState, privacyVersion, data)
		}
		out = append(out, corazaDetection{
			TsUnixSec: tsSec,
			VhostID:   vhostID,
			RuleID:    uint32(nonNegInt(d.ID())),
			Severity:  corazaSeverityLabel(d.Severity()),
			// RuleMsg stays copy-free under the cap: Msg() is either a
			// static rule-config string (process-lifetime — cloning would
			// duplicate it per event) or a macro-expanded fresh build.
			RuleMsg: truncateBytes(message, corazaRuleMsgMaxBytes),
			// Tags reference the rule's static config slice — no
			// per-request data, safe to share.
			Tags:          d.Tags(),
			TxID:          txID,
			RequestURI:    uri,
			RequestMethod: method,
			RequestHost:   host,
			ClientIP:      clientIP,
			// MatchData can be a substring slice of a large parsed buffer
			// (arg value out of a flooded query string) — must be owned.
			MatchData:     ownedTruncate(data, corazaMatchDataMaxBytes),
			WasBlocked:    wasBlocked,
			DefenseExempt: defenseExempt || evidence.corazaExempt(uint32(nonNegInt(d.ID()))),
		})
	}
	return out
}

// privateCorazaURI replaces each managed value in a request target with the
// URL marker, and masks the whole query of a request that carried one (or
// whose privacy version is unknown). Without a state it masks the whole target.
func privateCorazaURI(state *managedHeaderState, version int, uri string) string {
	if uri == "" {
		return ""
	}
	if state == nil || state.policy == nil {
		return "/" + managedHeaderMaskedURLPart
	}
	return state.policy.redactURI(state.policy.urlScanWindow(uri, corazaRequestURIMaxBytes, true), version < 0 || state.masked.Load())
}

// privateCorazaText replaces finding text that must not reach telemetry with
// the masked marker, so it stays distinguishable from a finding without text.
// An unknown privacy version, or a missing (unbound or reused) state, masks.
func privateCorazaText(state *managedHeaderState, version int, text string) string {
	if text == "" {
		return ""
	}
	if version >= 0 && state != nil && state.redact(text) != "" {
		return text
	}
	if state != nil && state.policy != nil {
		return state.policy.maskedText
	}
	return managedHeaderMaskedText
}

// corazaUnixNanoToSec converts the audit record's UnixTimestamp (which is
// NANOSECONDS in coraza v3.7.0) to whole Unix seconds, clamped to the
// uint32 range. Non-positive timestamps map to 0.
func corazaUnixNanoToSec(ns int64) uint32 {
	if ns <= 0 {
		return 0
	}
	sec := ns / 1_000_000_000
	if sec < 0 || sec > 0xFFFFFFFF {
		return 0
	}
	return uint32(sec)
}

// corazaVhostIDFromHeaders reads X-Apx-Vhost-Id from the audit log's
// request headers (case-insensitively — Coraza lowercases header keys
// internally, but we don't depend on that) and parses it to a uint.
// Returns 0 when the header is absent, the request-headers audit part is
// disabled, or the value doesn't parse — a rare fallback.
func corazaVhostIDFromHeaders(headers map[string][]string) uint32 {
	if len(headers) == 0 {
		return 0
	}
	for k, vals := range headers {
		if !strings.EqualFold(k, corazaVhostHeader) {
			continue
		}
		for _, v := range vals {
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32); err == nil {
				return uint32(n)
			}
		}
		return 0
	}
	return 0
}

// nonNegInt clamps a possibly-negative rule id to 0 (rule ids are
// non-negative in practice; this is defensive for the uint32 cast).
func nonNegInt(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// init registers the writer under the name "apx_stats" so the Coraza
// config directive `SecAuditLogType apx_stats` selects it. Registration
// runs before any WAF is built, so it's safe to wire here.
func init() {
	plugins.RegisterAuditLogWriter("apx_stats", func() plugintypes.AuditLogWriter {
		return &corazaAuditWriter{}
	})
}

// Interface guard.
var _ plugintypes.AuditLogWriter = (*corazaAuditWriter)(nil)

// The control plane overwrites this header before WAF processing. Reject
// ambiguous duplicate markers, including differently cased map entries.
func corazaDefenseExemptFromHeaders(headers map[string][]string) bool {
	var marker string
	count := 0
	for name, values := range headers {
		if !strings.EqualFold(name, "X-Apx-L7-Header-Exempt") {
			continue
		}
		if len(values) != 1 || count != 0 {
			return false
		}
		marker = values[0]
		count++
	}
	return count == 1 && marker == "true"
}

// Trust the WAF instance that processed this transaction, since a hot reload
// may have replaced the process-global StatsApp before audit logging runs.
func corazaTransactionSupportsExemption(tx corazaTxView) bool {
	producer := tx.Producer()
	if producer == nil {
		return false
	}
	for _, component := range producer.Rulesets() {
		if component == corazaHeaderExemptionSignature {
			return true
		}
	}
	return false
}

// A transaction advertising any v2-family proof never falls back to v1.
func corazaTransactionEvidenceVersion(tx corazaTxView) int {
	producer := tx.Producer()
	if producer == nil {
		return 0
	}
	version := 0
	for _, component := range producer.Rulesets() {
		if strings.HasPrefix(component, "APX_DEFENSE_EVIDENCE/") {
			if component != defenseEvidenceSignature {
				return -1
			}
			version = 2
		}
	}
	return version
}
