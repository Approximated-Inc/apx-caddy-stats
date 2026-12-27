# apx-caddy-stats

Copyright © Approximated Inc. All rights reserved.

No permission is granted to use, copy, modify, merge, publish, distribute,
sublicense, or sell copies of this software or any associated files without
prior written permission from the copyright holder.

## Versioned domain-health evidence

The existing per-vhost Caddy `vars` handler can set
`apx_domain_health_key` to the control plane's 64-character lowercase hex
routing fingerprint. After the matched route handles a request, the stats
handler reads that server-controlled variable and `vhost_id` from the request
context. A request header or replacer entry cannot supply the fingerprint.
Missing or invalid fingerprints produce no health row, preserving old-image
behavior. Internal `apx-monitor: true` probes are excluded as before.

The track emits unsampled compact counter deltas in the existing compressed
ingest batch, without another POST or another customer/upstream request:

```json
{"_type":"domain_health","ts":"2026-10-29T23:15:00Z","proxy_server_id":598,"vhost_id":123,"configuration_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_count":5,"routing_responses":4,"upstream_responses":3,"upstream_successes":2,"upstream_5xx":1,"proxy_errors":1}
```

Rows are keyed by `(minute, vhost_id, configuration_key)`. `ts` is the source
completion minute, never the shipping minute. Route generations stay separate
even within one minute. The configuration key adds no cardinality to the
normal method/status/country/ASN request counters.

- `request_count` counts every matched, fingerprinted request.
- `routing_responses` counts matched-route responses, including redirects,
  blocks and verified upstream responses. Cancelled requests without a final
  response do not count. A response written before the client cancels, such
  as an upgraded stream the client later resets, still counts. A terminal
  response-retry error still proves routing.
- `upstream_responses` requires a fresh Caddy response-latency placeholder plus
  a final response write/hijack or explicit terminal response-retry error. A
  selected upstream or nil handler error alone is insufficient. Ambiguous
  response evidence remains unknown. 401 and 500 still establish reachability.
- `upstream_successes` is its original upstream 2xx/3xx subset, and
  `upstream_5xx` its original 5xx subset. Caddy response rewrites do not change
  these categories. An upgraded 101 proves reachability without counting as a
  success.
- `proxy_errors` counts failed reverse-proxy attempts, not application 5xxs.

The live track shares the existing 16 shard locks. An app's live keys remain
bounded by `ingest.max_buffer_rows`, and the process admits at most 8192 health
record credits across all app generations. A credit follows its key through
detached snapshots, queued gzip bodies and delivery, and releases only on
delivery or drop. Existing admitted keys keep counting without sampling. Each
live key also reserves 384 bytes from its app's existing shared memory governor.
These are cardinality and allocation controls, not a literal process RSS bound.

Drain detaches maps under shard locks and aggregates outside the request
critical section. At most one health encoder runs process-wide. A busy encoder
drops health and preserves the other analytics in the same POST. A health
frame has a hard 4 MiB raw limit and is compressed once, inside the existing
single gzip stream. The limit covers the health contribution, not the other
analytics in a mixed POST. No separate POST or disk
spool is introduced. At the default 30-second cadence, ordinary drains can emit
up to 16384 health rows per minute per machine, before retries and reloads.

Stopping an app keeps health open, like the other HTTP analytics. Its final
drain ships buffered health rows, and late retired requests ship theirs through
the retired HTTP delivery, without extending Stop's wait bound. An app that was
provisioned but never started (a reload whose Start failed) is never stopped,
so its `Cleanup` closes health admission and releases its credits. Already
encoded health credits stay attached to their original delivery job, including
across retries, and release on queue eviction or final drop.

Overflow increments `apx_stats_domain_health_overflow_total`. Drops also count
in `apx_stats_domain_health_dropped_total{reason}`, with the fixed reasons
`capacity`, `pressure`, `retired`, `encode_busy`, `frame_limit`, `encode_error`,
`queue` and `delivery`. Neither metric has domain or fingerprint labels.
Missing/dropped telemetry is unknown, not proof that a domain is healthy or down.

Emit the variable only when the receiving app supports this row type and uses
cluster-scoped authenticated ingest. The app must match the captured key to
the current route before using it as current health evidence. This protocol
does not establish that all serving machines applied one generation and does
not replace public DNS or TLS verification.

## Domains folded into a catch-all route

A vhost with no per-domain behaviour has no route of its own. It is served by
the cluster's catch-all route, which sets an empty `vhost_id`, so its traffic
would have no attribution. `apps.apx_stats.fold_hosts` names those domains:

```json
{"apps":{"apx_stats":{"fold_hosts":{"a.example.com":42}}}}
```

The handler looks the Host up when the request arrives, before anything can
rewrite it. The port and one trailing dot are dropped and ASCII case folds. For
a host in the table:

- The table decides attribution. A `vhost_id` var left by any handler does not
  move it, and `apx_stats_fold_host_var_conflicts_total` counts disagreements.
- Blocked, rate-limited, shed and challenged requests are attributed too. They
  never reach a route's `vars`.
- Nothing downstream can read the table. It is not in the vars map or the
  replacer, and it adds no header, so responses and upstream requests don't
  change. A `{http.vars.vhost_id}` placeholder still reads what it read before.
- Every row carries a `request_id`. Reading Caddy's lazy UUID after the response
  adds `uuid` to a configured server log, and generated configs have no server
  logs block.

A host outside the table behaves as before. The control plane must leave out any
host a vhost's own route can serve, because the table outranks that route's var.

An entry with a non-canonical host or a zero id is dropped with a warning and
counted in `apx_stats_fold_hosts_dropped_total`, so it can't refuse a config. An
image without this field rejects the config, so the control plane gates it on the
`fold_host_table` capability.

Cost, measured on real Caddy at the fleet pins on a busy Mac, on top of a small
config. Each machine holds one copy, and a reload holds the old one until it
finishes:

| Entries | Config added | `/load` | Peak RSS added | Heap retained |
|---|---|---|---|---|
| 5,000 | 210 KB | 21 ms | 5 MB | 1.9 MB |
| 100,000 | 4.2 MB | 300 ms | 70 MB | 30 MB |

A lookup takes about 26 ns at any size and allocates nothing.

## Shutdown and reload

Caddy builds a new `apx_stats` app on every config load and stops the old
one. `Stop()` never waits on the network for long: the flush loop only drains
and encodes, and a separate ship worker POSTs.

- On Stop, an in-flight tick POST is left to finish (cancelling one the
  ingest has already read would double the batch on resend); its further
  retries stop, and if it failed its body is retried under the shutdown
  deadline. The final drain is queued behind it.
- `Stop()` waits for the final drain, encode and ship at most
  `ingest.stop_wait_ms` (default 2000), counted from Stop. A healthy ingest
  finishes inside that wait, so a graceful reload loses nothing. Against a
  hung ingest, or a final encode slowed by a starved CPU, Stop returns at the
  wait and the work continues in the background.
- On process exit (Caddy os.Exits right after stopping apps) Stop waits up to
  the shutdown deadline instead, so the final batch keeps its retries until
  the platform kills the process (Fly: `kill_timeout`, 5 s).
- Final shutdown shipping uses `ingest.shutdown_deadline_ms` (default 30000),
  starting during Stop's final flush. Each later retired-HTTP delivery has its
  own deadline of that duration. A deadline cuts its hung POST at once.
- Stopping and retired generations share two process-wide ship slots. A
  generation that can't get one drops its batch and counts it, so rapid
  reloads against a hung ingest can't pile up goroutines or bodies.
- At most two encoded batches wait to ship. A full queue drops the oldest.

Metrics: `apx_stats_stop_wait_seconds`,
`apx_stats_retired_ship_total{result=ok|deadline|busy|permanent|exhausted}`,
`apx_stats_ship_queue_dropped_rows_total`. Dropped rows also count in
`apx_stats_dropped_rows_total`.

## Overload control

`apps.apx_stats.overload` turns on a node-local overload controller. Absent,
the level reads 0 and nothing changes.

```json
{"overload": {"waf": "observe", "admission": {"mode": "observe"}}}
```

Modes are `off`, `observe` (count only) and `enforce`. Thresholds are plugin
defaults; an optional `thresholds` object overrides them for calibration.

The controller is process-global, so it survives reloads, and changes level
without a reload. Once a second it reads `/proc/stat` steal (and cgroup v2
`throttled_usec`, 10 s EWMA), Go scheduler latency (`/sched/latencies`, p99
over 10 s) and a modelled shared-CPU burst balance.

| Level | Enters on (3 consecutive samples) | Leaves |
|---|---|---|
| 1 conserve | throttle ≥ 100‰, sched p99 ≥ 20 ms, or a calibrated burst balance empty in < 300 s | 120 s calm (throttle < 50‰, sched < 10 ms), after 30 s at the level |
| 2 shed | throttle ≥ 300‰ or sched p99 ≥ 100 ms | 60 s without those, after 30 s; falls to 1 |

The burst model is `uncalibrated` (never triggers) until a throttle onset or a
fresh process (uptime < 120 s), and `unthrottled` when the node drains past
the largest balance without steal.

`apx.overload` is an in-process bridge for the Coraza fork's
`overload_policy`. At level ≥ 1 in enforce mode, `skip` routes (detect mode)
skip WAF evaluation and `skip_static` routes (block mode) skip only static
assets that pass a strict screen: GET/HEAD, no body, a plain path and query,
a dot only in the final path segment (so `/index.php/x.css` PATH_INFO is
evaluated), and headers CRS reads for injections kept plain: `Cookie`,
`User-Agent` and `Referer` limited to a strict character set with no SQL
keywords (`select`, `union`, `sleep`, ...), and no markup, `${`, shellshock
`() {`, backticks or line breaks in any header. Anything else is evaluated.
Observe mode counts would-skip.

The current overload config is the newest started, not yet stopped
`apx_stats` app's: a load that fails after `apx_stats` started rolls back to
the surviving app's config, and removing `apx_stats` turns control off.

The stats batch carries one `node_state` row per completed minute that was
not normal or had a non-zero counter, plus a heartbeat every 10 minutes:

```json
{"_type":"node_state","ts":"2026-10-28T17:10:00Z","proxy_server_id":768,"machine_id":"e2865013c51398","level_max":2,"l1_seconds":40,"l2_seconds":20,"reasons":3,"sched_p99_us_max":180000,"burst_est_s_min":-1,"burst_model":"uncalibrated","inflight_max":412,"admission_limit_min":24,"waf_skipped_detect":5120,"waf_skipped_static":0,"waf_would_skip":0,"shed_p0":0,"shed_p1":3,"shed_p2":88,"shed_p3":940,"would_shed":0,"gomaxprocs":1}
```

`reasons` bits: 1 throttle, 2 sched, 4 burst, 8 admission hard cap.
`burst_est_s_min` is -1 when unknown and capped at 1 000 000.
Metrics: `apx_stats_overload_level`, `apx_stats_overload_waf_skips_total{kind}`.

### Admission

`http.handlers.apx_admission` goes right after `apx_stats` in the stats
wrapper: `[apx_stats, apx_admission, subroute]`. It reads
`overload.admission` (`mode`, optional `min_limit` and `hard_limit`).

- Classes: P0 `/__apx_*`, ACME, `/healthy`, `/apxflyhealthcheck*` (never
  shed); P1 HTML navigations; P3 static assets; P2 everything else.
  A WebSocket/CONNECT upgrade or event-stream request is counted and shed
  like any other (the headers are the client's), and releases its slot once
  the response streams (101, a 2xx CONNECT, or `text/event-stream`).
- At level 2 the limit is `clamp(ceil(rate × target), 8, hard)`. `rate` is
  the admitted completions/s (10 s EWMA), held up by a peak decaying with a
  60 s time constant so shedding can't ratchet the limit down. `target` is
  `clamp(2 × normal mean latency, 1 s, 10 s)`, the normal latency learned
  only at level 0, so a slow origin alone is not overload.
  P3 sheds at in-flight ≥ 0.5 L, P2 at ≥ L, P1 at ≥ 1.5 L.
- The hard cap applies at any level: P2/P3 at `max(256, 2 × MemTotal MB)`,
  P1 at 1.25 × that.
- A shed is `503` with `Retry-After: 1..3`, `Cache-Control: no-store`,
  `apx-overload: 1` and a short body, on a kept-alive connection. It has no
  vhost, so it records no counter row; `node_state.shed_*` counts it.
- Observe mode counts `would_shed` and admits. The admit path allocates
  nothing (≈ 70 ns with the latency clock); a shed takes ≈ 130 ns.

## Refused request events

The request event buffer is bounded by a row cap, the machine's memory share and
its memory ceiling. At the row cap every later request event of that flush window
is refused. Near a memory limit most are, and one can still fit when memory frees
up or the event is small. Either way a visitor's early errors can arrive without
the successes after them. A window's first request event is always kept, also over
a memory limit, so a window that refused events always has one to say so.

Every request event of such a window carries six fields, the same on each:

- `"window_id"`: a random 64-bit number, new for every flush, so no other window,
  machine or restart shares it. Send it as is: it can be past 2^53.
- `"window_start_ms"`, `"window_end_ms"`: when the window began and ended, from one
  flush to the next, in milliseconds of the machine's clock.
- `"window_kept"`: how many request events the window kept. Fewer in the table means
  that a part was lost or is on its way.
- `"window_refused"`: the requests from the first refusal on that have no event,
  refused or skipped by sampling. It is the most any visitor can be missing, apart
  from what sampling before the first refusal already stands for.
- `"window_refused_ok"`: the part of `window_refused` that could be a success of the
  origin: not answered with a 4xx, not a challenge page or a block, not exempt from
  defenses and not behind a front proxy. An error flood that fills the buffer
  refuses mostly errors and leaves it small.

They are the last fields of the row and absent when nothing was refused. They are
part of each event, so they can't be lost while an event of their window arrives,
and they are the same in every part of a split flush. Sampling alone does not set
them: a sampled row carries its weight in `sample_rate`.

A flush lost whole sends no mark. A consumer must not judge a share (errors, tool
user agents) without allowing for the missing requests. Counts such as WAF
detections and distinct failing paths only get lower. An app that does not know
the fields ignores them.

The app can also discard request events itself, over its rows-per-minute limit, and
still answer 204. The plugin can't see that, so only `window_kept` tells, and only
if another part of the window was stored and the window had refused events.

## Request correlation

With request events enabled in `mode_v2`, `request_id` contains Caddy's
per-request UUID from `{http.request.uuid}`. The control plane sets
`X-Apx-Request-Id` to the same placeholder in the reverse proxy's upstream
request headers, replacing client-supplied values. The ID stays the same
across proxy retries; separate incoming requests receive separate IDs.
The stats handler reads Caddy's replacer, never the inbound header.
Legacy event payloads are unchanged.

## L4 block telemetry

`layer4.handlers.apx_l4_block_stats` records a configured close-rule match.
Place it after PROXY-protocol decoding and immediately before `close`:

```json
{"handle":[{"handler":"apx_l4_block_stats","reason":"ip"},{"handler":"close"}]}
```

The reason is required and must be `ip`, `sni`, `ja3`, `ja4`, or `abuseipdb`. The handler
uses the existing `apx_stats` app and records the decoded connection address;
it does not read TLS data or change matching, forwarding, or blocking policy.
Only routes containing the handler record blocks. Existing L4 connection and
fingerprint counters are unchanged.

The normal authenticated gzip/NDJSON flush, including shutdown, carries rows:

```json
{"_type":"l4_block","ts":"2026-09-16T23:00:00Z","proxy_server_id":42,"ip":"203.0.113.9","reason":"ip","connection_count":2}
```

Counts retain the observation minute and aggregate by canonical IP and reason.
IPv4-mapped IPv6 addresses normalize to IPv4; IPv6 scope zones are removed.
Each app instance holds at most 10,000 distinct keys between drains. Existing
keys keep counting at capacity; additional keys contribute to fixed source
scalars emitted with IP `::` and the **flush minute**. Reputation closes use
`reason=abuseipdb`; their capped increments use `reason=abuseipdb_overflow`.
Existing close reasons keep `reason=overflow`. The handler cannot configure
either overflow reason. Both sources share the same 10,000-key cap; only two
scalar overflow counters exist. Source-specific reputation rows require a
cluster-scoped analytics credential.
Overflow has no client attribution or exact observation minute, so report
windows must account for this timing limitation. Admission and drain share a
mutex, and key sizes are bounded independently of caller-controlled strings.

These are matched configured closes, not all failed TLS handshakes, network
failures, or proof of upstream success. Delivery uses the existing best-effort
flush transport; exhausted retries can lose a batch. No heartbeat is emitted,
so an empty table alone does not establish recorder health.

The consumer, migration, and gated config generator shipped in
[approximated PR #212](https://github.com/Approximated-Inc/approximated/pull/212).
Existing image manifests 1–3 omit this handler; manifest 4 is reserved for an
image containing it. To roll out:

1. Merge this producer PR, then pin its full immutable commit in the fleet
   Dockerfile. Keep the deployed Caddy and other plugin pins unchanged.
2. Build and probe an `apxm4` image, including real PROXY-protocol close and
   telemetry delivery. Do not apply manifest 4 to an older binary.
3. Canary one approved cluster through the normal image rollout workflow;
   verify every machine's image and loaded config, then fresh `l4_blocks_1m`
   rows and overflow reporting before expanding.
4. Roll back through the normal workflow to the recorded previous image and
   capability-compatible config. Confirm recorder handlers are removed before
   an old binary is asked to load that config.

The producer change itself does not publish an image or activate recording.

## Challenge attempts

The `apx_challenge` handler sets the `apx_challenge_outcome` request var (and
`apx_challenge_reason` beside it), and now `apx_challenge_source`: who asked for
the challenge. The stats handler reads all three, including on requests that
carry `apx-monitor: true`. That header is client-controlled, so a verify
carrying it must still leave its outcome. Counters, request events and every
other track still skip monitor traffic.

Each aggregated row is one NDJSON line. `source` sits between `outcome` and
`attempt_count`:

```json
{"_type":"challenge_attempt","ts":"2026-11-08T12:00:00Z","proxy_server_id":42,"vhost":"example.com","ip":"203.0.113.7","outcome":"failed_proof","source":"automatic","attempt_count":3}
```

- `source` is one of `automatic`, `staff`, `customer`, `edge_sequence`,
  `reputation`, `unknown`, or `""` when the challenge plugin sets no var. Any
  other value in the var is written as `unknown`. It is always written, so a
  row without the key came from a stats build before this change.
- The key is (vhost, ip, outcome, source, minute). `ts` is the minute the
  outcome was recorded, not the flush minute.
- At 50,000 keys, new page outcomes that carry a source (`issued_*`,
  `not_shown_*`) are dropped and only counted in a metric. Bare `issued` and any
  row with an empty source are not lenient to lose, so they use the reserve too. Every other outcome may use 5,000 more keys. A
  drop past that, a dropped ship job, or a failed delivery marks the lost
  minute.

Lost minutes ship as one row each:

```json
{"_type":"challenge_loss","ts":"2026-11-08T12:00:00Z","proxy_server_id":42,"lost_count":1}
```

The loss map is process-wide, holds at most 1,440 minutes per cluster (the oldest merges
into a later minute at the bound, so a loss minute can move later and a
historical read whose end is before now can miss it), and a row leaves it only when the batch
carrying it is delivered. A retired instance whose delivery fails hands its
minutes to whichever instance flushes next. A process exit with an undelivered
batch, and a crash's unflushed map, are not covered.

## Upstream failure reasons in request logs

With request events enabled in `mode_v2`, failed proxy requests can include
`upstream_failure_reason`. This optional field is omitted for successful
requests and legacy events; disposition and sampling rules are unchanged.

Reasons: `dns_timeout`, `dns_error`, `connect_timeout`, `connection_refused`,
`connection_reset`, `tls_certificate_error`, `tls_handshake_timeout`,
`tls_handshake_error`, `request_write_timeout`, `request_write_error`,
`response_header_timeout`, `upstream_eof`, `no_upstreams_available`, `unknown`.

The reason describes the proxy's observed failure, not which network operator
caused it. Only the final error before response headers is classified. An origin
HTTP 5xx response and a successful retry do not acquire a transport failure reason.
Client cancellation is excluded. Failures while streaming a response body are
outside this version's scope. When the available error evidence cannot identify
the reason, the category is `unknown`; elapsed time is never used to guess.

Caddy preserves typed errors from its normal HTTP transport. Some custom
transports or response handlers erase that evidence. In particular, a plain error
from a custom `handle_response` handler is indistinguishable from a transport
error at the outer handler and can retain a proxy-failure classification with
either an unknown or typed reason. Built-in
response-handler errors and exhausted response-based retries are excluded using
the pinned Caddy error metadata, covered by integration tests.

When the managed Header privacy WAF connector withholds an error's text, the
reason comes from the connection-stage evidence recorded after that request's
last successful connection (a dial or a reused pooled connection) if all of it
agrees, and is `unknown` otherwise. A dial failure followed by a successful
connection, such as a load-balancer retry to another upstream or the other
address family of one hostname, therefore never classifies a later failure.

Connection-stage hooks keep bounded request-local evidence and emit no raw error
messages, addresses, certificates or headers. The control plane must deploy its
optional-field ingestion, ClickHouse migration and log-reader changes before the
new proxy image is rolled out. Historical rows retain a generic failure outcome.

Coordinate overlapping handler changes with open PR #13 (JA4); keep PR #16's
JSON encoding fix independently mergeable. PR #10 (unified plugin/gate) was
closed without merging; if that work resumes, its separate gate will need
equivalent failure capture. PR status checked on 2026-09-14; this work starts
from the image's `3ae643eb9957d2d7d9bf4cfae81201e35f3381bb` pin.

## Managed Header privacy

`apx_defense_evidence` in `capture_privacy` mode receives the Header name/value
pairs of the cluster's Defense rules. Telemetry masks only requests that carry
one: a field of a managed Header name that equals a managed value after
trimming, ASCII case folding and CRS-style URL/HTML decoding (each element of a
comma-separated list; an IP in any textual form). For such a request every WAF
finding's `rule_msg`/`match_data` is masked, since CRS transforms can rewrite the
value. Any finding text containing a managed value of 8 bytes or more, directly
or after up to three rounds of CRS-style URL/HTML decoding, is masked too. In
finding text and URLs (below) a value's `+` also matches a space, as CRS
decodes it. `request_events.ua` is masked when it is a managed value or embeds
one managed under another Header name; `forwarded_ip` and the unique-client
hash IP when they are a managed IP.

The URL is masked by part, keeping its shape. In the WAF finding's
`request_uri` and in `request_events.path`/`path_bucket` (and the Edge Verify
path bucket), a path segment or query parameter that contains a managed value
of 8 bytes or more, directly or after up to three rounds of CRS-style URL/HTML
decoding, becomes `[masked]`, on any request. For a request that carries a
managed value, a segment that holds any managed value as a whole token (or a
managed IP in any textual form) is masked too, and its whole query becomes
`[masked]`. A value spanning segments or parameters masks the whole path or
query. A value holding a literal `?` sent raw is split between the path and
the query: the last path segment and the first parameter both become
`[masked]` (the whole path and query when the value reaches further).
Redaction runs before the URL is truncated, over the kept bytes plus 6 KiB, so
a value straddling the limit is not partly shipped; a segment or parameter that
starts within the limit, holds an escape and is cut by that scan window (a
value encoded over several rounds) becomes `[masked]`. A path longer than that
window is recorded as the redacted window, with a segment the window cuts past
the kept bytes as `[masked]`, so `path_bucket` (which reads segments past the
kept bytes) never sees unscanned text; for such a path it reflects only the
scanned prefix. A WAF transaction bound without a privacy state ships
`request_uri` as `/[masked]`.

Limits: the scan window bounds a value's encoded form, not every obfuscation.
A value padded with `%00` per byte (removed by CRS `removeNulls`) or written as
HTML entities per byte (`&#x..;`) can start in the kept bytes and end past the
window, so a prefix of it may ship. Either requires a client that already
knows the value to encode it deliberately.

Masked text is `[masked: managed header value]` and a masked forwarded IP is
`100::` (RFC 6666 discard-only), so masked is distinguishable from absent (`""`,
`::`). If a managed value would itself appear in a marker, the text marker falls
back to `[masked]`, then `[*]`, then `""`, the URL marker to `[*]`, then `-`,
then `""`, and the IP to `100::1`, `100::2`, ...

The stamped `X-Apx-Defense-Evidence` value is
`http=<0|1>;coraza_all=<0|1>;coraza_rule_ids=<ascending ids>`, using only bytes
CRS 920274 accepts at paranoia level 4. Selectors for CRS rules outside this
image's catalog are skipped and logged once when the config loads.
