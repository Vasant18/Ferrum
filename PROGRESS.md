# Ferrum: progress

What each part of Ferrum built, how it was checked, and what was left out on purpose. Theory: [the knowledge base](Reverse-Proxy-Knowledge-Base.html) and [docs/kb](docs/kb/index.html). Code: [`rproxy/`](rproxy/).

## Tracker

| Topic | Status | Notes |
|---|---|---|
| Core Networking (TCP, HTTP/1.1, forwarding, keep-alive, chunked) | 🟢 **Implemented + hardened** | `http.rs` (parsing/framing) + `proxy.rs` (Conn, forwarding) + `main.rs` (accept loop). 24 unit tests. Request-smuggling gaps closed. |
| Routing (host/path/method, precedence) | 🟢 **Implemented** | `router.rs`: RouteTable + PathMatcher (exact/prefix/wildcard/regex/any) + host/method filters + specificity-ranked `find()`; CLI route specs; shared as `Arc<RouteTable>`. 404 on no match. 36 unit tests. |
| Load Balancing (RR, weighted, least-conn, consistent hashing) | 🟢 **Implemented** | `balancer.rs`: `Upstream` pools + 7 algorithms (rr/wrr/rand/lc/lrt/iphash/chash) + RAII `Lease`; `Route` now targets `Arc<Upstream>`; `--upstream NAME=SPEC` CLI. 52 unit tests. Live-verified all algos. |
| Health Checks (active/passive, retries, circuit breaker) | 🟢 **Implemented** | `balancer.rs`: per-server `Breaker` (Closed/Open/HalfOpen) + shared passive/active feeds via `Server::record_*`; `health.rs`: one prober task per upstream (`GET /health`, timeout, `probe_due` gate); `proxy.rs`: connect-retry loop (idempotent + pre-body + cap 2); `;health=PATH` spec suffix + `--hc-*` flags. 72 unit tests. Live-verified ejection, recovery, retry, and cap all with default config. |
| Proxy Headers & Rewriting (XFF, host/URL rewrite) | 🟢 **Implemented** | `rewrite.rs`: pure sync transforms over head structs — four forwarded headers (XFF append, X-Real-IP overwrite, XFH/XFP set-if-absent), segment-aware path rewriting (`strip`/`prefix`, query preserved), Host rewriting with original capture, request/response header rules, protected-header guardrail; route-spec `;option` grammar + `--no-forwarded`; fixed transform ordering. 99 unit tests. Live-verified all four headers, append-vs-overwrite, path+Host+response rewrite ordering, guardrail. |
| Middleware (pipeline, auth, rate limiting) | 🟢 **Implemented** | `middleware/` dir: sync two-phase `Middleware` trait (`on_request` fwd / `on_response` reverse) + `Chain` + `ReqCtx` + `Decision`/`Rejection`; five middleware — request-id, access-log (`observe.rs`), Basic/Bearer auth + require-user authz (`auth.rs`, constant-time + own base64), token-bucket rate limit (`ratelimit.rs`, 16-shard `std::sync::Mutex`, lazy refill, socket-IP key); fixed order log→request-id→ratelimit→auth→authz; per-route `;auth=/rate=/burst=/realm=/require-user=` via an option partition in `router.rs`; `--no-request-id`/`--no-access-log`; bounded 64 KB rejection drain in `proxy.rs`. 152 unit tests. Live-verified the ordering proof (`401×5 then 429×5` on an unauth flood), 403≠401, drain+keep-alive, and that rejections never hit the backend. |
| Performance (pooling, buffers, timeouts) | 🟢 **Implemented** | `balancer.rs`: per-`Server` bounded LIFO idle-connection pool (`std::sync::Mutex<Vec<PooledConn>>`, lazy idle-timeout eviction, max-size cap dropping the newest on overflow) + `Lease::take_conn`/`return_conn`; `proxy.rs`: five-condition `is_poolable` predicate (framing, backend `Connection: close`, HTTP/1.1, no I/O error, drained buffer) + `Conn::buffer_is_empty`, `BACKEND_RESPONSE_TIMEOUT` around the response-head read; wired into `serve_one` (pool-hit skips connect entirely, backend leg asks for `keep-alive`, poolability captured *before* the client-leg rewrite touches the response head); `--pool-max-idle`/`--pool-idle-timeout`/`--backend-timeout` CLI flags, global only. 168 unit tests. Live-verified connection reuse (`[pooled]` tag + backend accept counts), honoring a backend's own `Connection: close`, pipelining unaffected, idle-timeout eviction, and a hung backend producing a 504 + breaker ejection. |
| Security & TLS (termination, mTLS, slowloris) | 🟢 **Implemented** | `tls.rs`: rustls + tokio-rustls (`ring` provider), PEM loading, TLS1.3+1.2 with no path to anything older, ALPN pinned to `http/1.1`, mTLS as `off`/`optional`/`required` via `WebPkiClientVerifier`, 4 startup guardrails, `TLS_HANDSHAKE_TIMEOUT`; `security.rs`: `ConnLimiter` (global + per-IP, `Drop`-released) + hand-rolled `Cidr`/`CidrList` (deny-beats-allow, allow-list is default-deny, IPv4-mapped normalized) + `Limits`/`parse_size`; `proxy.rs`: `handle_client`/`serve_one` now generic over `S: AsyncRead + AsyncWrite + Unpin`, `scheme` threaded into `ForwardContext` (fills the proxy headers seam), `BodyCopy` + `copy_body_limited` enforcing the body cap mid-stream, 431 on header count, 413 on body; `main.rs`: handshake moved INSIDE the spawned task, 10 CLI flags. 214 unit tests. Live-verified TLS, mTLS reject/admit, 413/431, CIDR, connection cap, slot reuse, and that 3 stalled handshakes don't block the accept loop. |
| OS Internals (epoll/kqueue, Tokio internals) — theory | 🔵 **Studied** | Theory only, no production code. [`docs/os-internals.md`](docs/os-internals.md): the `read()`-blocks problem and C10K; `select`→`poll`→`epoll`/`kqueue`→`io_uring` and why O(n)→O(ready) is the whole ballgame; the full `.await`→`Waker`→reactor→`kevent` path traced through Ferrum's own `Conn::read_head`; this machine's actual stack (Darwin arm64 → **kqueue** not epoll, `mio 1.2.2`, 8 worker threads from `#[tokio::main]`); Ferrum's 3 production spawn sites and its await map (**only 3 of 13 files hold a production `.await`**; `balancer.rs` has zero); a blocking-the-executor audit that found the no-lock-across-await guarantee is **compiler-enforced**, not conventional; and nginx read back as the same architecture. Turned up 2 real findings, recorded not fixed. |
| Observability (logs, metrics, tracing) | 🟢 **Implemented** | `metrics.rs`: from-scratch registry — status-class counters, `active_connections` gauge (RAII `ConnGauge`), fixed-bucket duration histograms (cumulative `le` computed at scrape time), hand-rolled Prometheus text renderer, zero locks/allocations at record time; `logging.rs`: leveled error log (`error!`..`debug!` macros, `--log-level`, hand-rolled RFC 3339) — per-request diagnostics demoted to `debug`, silent by default; `observe.rs`: access log upgraded to one JSON object per line (RFC 8259 escaping of attacker-controlled values, stage timings, `--log-plain` escape hatch); `proxy.rs`: per-stage `Instant` stamps (route/connect/TTFB) + metrics recorded at every exit path; `admin.rs`: separate admin listener (`--admin`, off by default) serving `/metrics` + `/health` JSON with a 5 s deadline. 230 unit tests. Live-verified JSON log via `jq`, counters/histogram/gauge movement, rejection attribution, `/health` ok→degraded→recovered, admin-plane isolation, `--log-plain` + `--log-level debug`. |
| Caching (LRU, TTL, ETag, revalidation) | 🟢 **Implemented** | `cache.rs`: sharded approximately-LRU store (16 `std::sync::Mutex` shards, per-shard byte+entry budgets, lazy TTL, `Arc<[u8]>` bodies) + pure RFC 9111 semantics (GET-only, 200/301/404, `Authorization`/`Set-Cookie`/`no-store`/`private` gates, `s-maxage`>`max-age`, `no-cache`=store-but-always-revalidate, `Vary` two-step keying, full-key equality so hash collisions miss); `proxy.rs`: lookup after middleware (auth before cache), fresh hit skips the balancer lease entirely, stale entries send `If-None-Match` and a 304 re-stamps+serves (`X-Cache: REVALIDATED`), `TeeWriter` captures streamed bodies with zero extra reads, RFC 9111 §4.4 unsafe-method invalidation, client `If-None-Match` answered 304 at the proxy; `;cache[=SECS]` route option (third partition family), `--cache-max-*` flags, `cache_events_total` metrics, `"cache"` access-log field, `X-Cache`+`Age` headers. 250 unit tests. Live-verified all 13 checks incl. both revalidation legs, Vary variants, POST invalidation, LRU eviction under a 16 KB budget. |
| Production Features (graceful shutdown, config, hot reload) | 🟢 **Implemented** | `config.rs`: hand-rolled TOML-subset parser that LOWERS the file onto the existing CLI vocabulary (one parser per value forever; CLI-beats-file precedence falls out of arg ordering; duplicate keys are errors; line-numbered messages) + `--config`/`--validate` (nginx -t); `main.rs`: parse loop extracted into `parse_settings` (boot, --validate, and reload share ONE path), accept loop `select!`s accept vs SIGTERM/SIGINT/SIGHUP, graceful shutdown = drop listener → drain flag → poll the security and TLS part's ConnLimiter to zero under `--drain-timeout` (double-signal skips the wait), SIGHUP reload builds the whole new table off to the side and swaps one `Arc` pointer (invalid config rejected wholesale, old config stays live); `proxy.rs`: `RwLock<Arc<RouteTable>>` snapshotted PER EXCHANGE (mid-flight keeps its table, next keep-alive request sees the new one), drain forces `Connection: close`; `health.rs`: probers hold `Weak<Upstream>` and expire with their table. Graceful restart + worker processes explained, deliberately not built. 261 unit tests. Live-verified: file boot, --validate both ways, CLI-over-file, reload under a concurrent slow request, broken reload rejected, clean drain (`Connection: close` + exit after in-flight completes), deadline cut of a too-slow request. |
| Basic WAF (SQLi/XSS/traversal detection, reputation) | 🟢 **Implemented** | `waf.rs`: normalization first (two-pass percent decode with double-encoding flagged AND scored, entity decode, whitespace collapse, null-byte flag, path canonicalization with climb-above-root detection) + a ~16-rule table (data, not code) scanned over path/query/UA/Referer + CRS-style anomaly scoring (lone quote 2, unambiguous attack grammar 10, block only ≥ threshold) + `Reputation` (16-shard strikes → temp ban with health checks-style doubling backoff, lazy decay, process-wide store surviving production features reloads); wired as an middleware middleware at log → request-id → **waf** → ratelimit → auth → authz; `;waf=block\ | detect` + `;waf-threshold=N`; `--waf-ban-after/-secs`; rule names log-only (no payload-tuning oracle); `waf_events_total` metrics + `waf_score` log field. Body inspection deliberately absent (streams stay flat-memory). 280 unit tests. Live-verified: SQLi/XSS/traversal/double-encoded payloads 403'd with zero backend contact, benign lookalikes pass, 3 convictions → ban → innocent request also 403 → decay → served, detect mode forwards + logs, unprotected route untouched. |
| Scalability (clusters, HA, anycast) — theory | 🔵 **Studied** | Theory only, no production code — the course's closing move. [`docs/scalability.md`](docs/scalability.md): who balances the load balancers (DNS → VRRP → anycast → L4-over-L7, and why they layer); **a verified audit of Ferrum's own state** against the KB's don't-share / share-approximately / share-for-real hierarchy — route table, health state, pools, and metrics ship to N instances unchanged; rate limits, WAF reputation, and the cache go quietly approximate (×N admission, ×N strike budgets, ×N misses — each with its remedy); only "exactly-one-does-X" needs consensus (etcd leases; *use a store, don't implement Raft*); sessions externalize so `iphash` affinity becomes unnecessary; CDN integration lands on three seams already built (proxy headers XFF trust + security and TLS CidrList, caching as cache layer two via `s-maxage`, performance pools serving origin pull); every part's fleet-scale reappearance mapped (chash → Maglev, breakers → fleet membership, SIGHUP → xDS, drain → rolling deploys). **Course complete: 14/14.** |
## Core networking: what was built

- [x] TCP listener, task-per-connection accept loop (`main.rs`)
- [x] Request/response head parsing into structs (`http.rs`)
- [x] Forwarding to one backend (CLI-configurable), response relay (`proxy.rs::serve_one`)
- [x] Content-Length bodies both directions, windowed streaming (`Conn::copy_exact`)
- [x] Client-side keep-alive loop with per-request backend connections
- [x] Chunked transfer encoding relay (incl. extensions stripped, trailers forwarded)
- [x] Extras: hop-by-hop header stripping, CL+TE rejection (anti-smuggling), head size cap,
      slowloris head-read timeout, backend connect timeout, 400/408/502/504 error responses,
      TCP_NODELAY, HTTP/1.0-backend (until-close) response handling
- [x] Security hardening: reject bare CR/LF in message heads (strict CRLF
      splitting, no `str::lines()`); reject duplicate Content-Length / Transfer-Encoding;
      strict all-ASCII-digit Content-Length parsing; strip incoming Transfer-Encoding
      before re-declaring canonical framing on both legs (no duplicate TE to backend/client)

**Verified end-to-end:** `cargo test` (19 tests), GET/POST via curl against python backends,
100 KB binary body round-trip byte-identical, chunked request via netcat, 20 concurrent requests,
dead backend → 502, garbage request → 400, keep-alive connection reuse confirmed by curl.

**Run it:** `cargo run -- 127.0.0.1:8080 127.0.0.1:9000` (shorthand: bare host:port = catch-all).

## Routing: what was built

- [x] `router.rs`: `RouteTable`, `Route`, `PathMatcher` (Exact / Prefix / Wildcard / Regex / Any)
- [x] Match dimensions: host (port-stripped, case-insensitive), method, path
- [x] Precedence by computed specificity (exact > wildcard > longest-prefix > regex > any;
      host- and method-scoped routes rank above bare ones) — order-independent, not declaration-order
- [x] CLI route specs `[METHOD ][host]path_expr=BACKEND`; `/**` prefix, `/*` wildcard, `~regex`
- [x] `http::target_path` (strip query) + `http::host_without_port` (incl. IPv6) helpers
- [x] Router shared as `Arc<RouteTable>`, cloned per connection, lock-free reads
- [x] 404 Not Found on no matching route (well-formed request, just unserved)

**Verified end-to-end:** `cargo test` (36 tests), two live backends with 5-route table —
prefix/catch-all/method/host/regex all routed correctly; exact-beats-prefix precedence; 404 on no
route; keep-alive serving two requests on one connection to different backends.

**Run with routes:** `cargo run -- 127.0.0.1:8080 /api/**=127.0.0.1:9001 /=127.0.0.1:9000`

## Load balancing: what was built

- [x] `balancer.rs`: `Upstream` (named pool + algorithm + servers), `Server`
      (addr + `AtomicUsize` inflight + `AtomicU64` EWMA), `Lease` (RAII), `Algorithm` enum
- [x] All 7 algorithms: Round Robin, Weighted RR (pre-expanded index vector),
      Random (thread-local xorshift, no `rand` dep), Least Connections (O(n) inflight scan),
      Least Response Time (EWMA µs, α=0.2, untried-first), IP Hash (explicit FNV-1a),
      Consistent Hash (160 vnodes/server, sorted ring, `partition_point` lookup)
- [x] RAII `Lease`: inflight released on **every** exit path via `Drop`; RTT recorded into
      EWMA only after `mark_served()` — a failed connect must not teach LRT to prefer dead servers
- [x] `Route.backend: String` → `Route.upstream: Arc<Upstream>`; `find()` → `Option<&Arc<Upstream>>`;
      a single backend is now a 1-member `rr` pool (`Upstream::single`)
- [x] CLI `--upstream NAME=SPEC` where `SPEC = algo:server[*weight][,server...]`; 3-rule route
      resolution (declared name → `host:port` auto-wrap → error); startup validation
      (empty pool / bad addr / unknown algo / zero weight / duplicate name all reject with exit 1)
- [x] the health checks part seam: `Server::available()` hardcoded `true`, already honored by every `select` branch
- [x] Observability: per-request log line `-> name[algo] addr (inflight=N)`
- [x] 52 unit tests (36 existing kept green, mechanical `find()`/`route_to` adjustment only)

**Verified end-to-end:** `cargo test` (52 tests); 3 python backends on :9001–:9003
driven by `curl` loops — rr cycles `9001,9002,9003`; wrr `*5,*1` gives 50:10 over 60 requests;
iphash & chash each pin one client to one server; rr over `[alive, dead]` alternates `200 502`
(dead server still picked → 502, confirming the health checks seam); old core networking / routing bare-`host:port`
invocations still work unchanged; all four bad configs reject at startup with exit 1.

**Run with a pool:** `cargo run -- 127.0.0.1:8080 --upstream 'api=lc:127.0.0.1:9001,127.0.0.1:9002' '/api/**=api' '/=127.0.0.1:9000'`

## Health checks: what was built

- [x] `balancer.rs`: per-server `Breaker` — a three-state machine (`Closed` serving,
      `Open` tripped/cooling, `HalfOpen` one recovery trial outstanding). All fields are
      `Relaxed` atomics; every method takes `now: Instant` so the machine is testable
      without sleeping. Transitions: `Closed->Open` on `fail_threshold` consecutive
      failures; `Open->HalfOpen` when the cooldown elapses (`probe_due` admits exactly one
      trial per episode); `HalfOpen->Closed` on `success_threshold` consecutive successes;
      `HalfOpen->Open` (backoff doubled) on a failed trial
- [x] Shared passive + active feeds: both funnel through `Server::record_success` /
      `record_failure` into the *same* breaker counters. Passive = real client exchanges
      via `Lease` on drop (`mark_success`/`mark_failure`; a 4xx counts as success — the
      backend is fine); active = the `health.rs` prober. Neither feed knows the other
      exists, so a trafficked server trips from client failures without a probe, and an
      idle server still recovers via probes
- [x] `Server::available()` (the load balancing seam that was hardcoded `true`) now returns
      `breaker.allows_traffic()`, true only in `Closed`. No `select` branch changed —
      routing already skipped unavailable servers, so ejection "just worked" once the flag
      became real
- [x] `health.rs`: one `probe_loop` task per upstream, spawned at startup. Each tick sleeps
      `interval`, snapshots which servers are `probe_due`, then probes them concurrently
      (`GET <path>` with `Connection: close` under `timeout`); 2xx = success, everything
      else (refused/timeout/malformed/non-2xx) = failure. `apply_probe_result` maps the
      outcome onto the breaker and logs any transition
- [x] `proxy.rs`: connect-retry loop gated on **three** conditions, all required — (1)
      attempts remain (cap `MAX_RETRIES = 2`), (2) the method is idempotent (safe to
      replay), (3) still at the connect stage (no request-body bytes forwarded yet). Only a
      failed *connect* retries onto a fresh pick; a failure after the head was sent (5xx,
      mid-response I/O) is not replayable. Retries are tagged `[retry N/2]` in the log
- [x] Exponential backoff: cooldown starts at `backoff_base`, doubles on each failed
      HalfOpen trial, caps at `backoff_max`, and resets to base on recovery
- [x] Recovery: `probe_due` keeps admitting a `HalfOpenTrial` while HalfOpen (not just the
      first tick), so a server that needs `success_threshold` (default 2) consecutive probe
      successes can actually reach it. The anti-hammering ceiling stays the Open cooldown —
      a *failed* trial trips straight back to Open with a doubled backoff, so a truly dead
      backend is still probed at most once per (growing) cooldown, not once per tick
- [x] CLI surface: per-upstream `;health=PATH` suffix on the `--upstream` spec (inherits
      global thresholds, overrides only the path); global `--hc-interval`, `--hc-timeout`,
      `--hc-fail`, `--hc-success`, `--hc-backoff-base`, `--hc-backoff-max`. The CLI now
      builds pools via `Upstream::from_spec_with_health` (the old `from_spec` is retained as
      the default-config API, exercised by tests)
- [x] 72 unit tests (52 from the load balancing part kept green; +20 for breaker states, backoff, passive
      feed, prober-driven recovery, spec health suffix, prober mapping)

**Verified end-to-end:** `cargo test` (72 tests); release binary driven against
python backends on :9001–:9003, all with the **default** config (`--hc-interval 1s --hc-fail 2`,
no `--hc-success` override). **Ejection:** killing 9002 tripped `127.0.0.1:9002 Closed->Open`
after 2 failed active probes; the 9-GET loop returned only `9001`/`9003` with zero 502s, and
failed HalfOpen trials doubled the cooldown live (1s→2s→4s). **Recovery:** restarting 9002
produced `HalfOpen->Closed` (backoff reset to 1s), and 9002 rejoined rotation — the follow-up
9-GET loop split evenly 3/3/3 across all three backends. **Retry (the sole coverage — the loop
has no unit test):** with `rr:127.0.0.1:9001,127.0.0.1:9099` (9099 closed) and `--hc-fail 100`
so the dead server stayed pickable, all 6 GETs returned `200` with `[retry 1/2]` lines showing
the retry landing on 9001; a POST loop returned alternating `502 200`, proving non-idempotent
requests are not replayed; with three dead servers + one alive, the highest marker observed was
`[retry 2/2]` (never `3/..`) and a GET that drew dead picks for all three attempts correctly gave
up with 502. (An earlier build wedged in HalfOpen under the default `success_threshold=2` because
`probe_due` returned `None` for HalfOpen after the first trial; that was fixed by continuing to
admit trials while HalfOpen, and a prober-loop-shaped regression test now guards it.)

**Run it:** `cargo run --release -- 127.0.0.1:8080 --upstream 'api=rr:127.0.0.1:9001,127.0.0.1:9002;health=/health' --hc-interval 1s --hc-fail 2 '/**=api'`

## Proxy headers and rewriting: what was built

- [x] `rewrite.rs`: the whole part is **pure synchronous transforms over head
      structs** — no sockets, no async, no I/O. `RewriteRules::apply_request`
      mutates a `RequestHead`, `apply_response` mutates a `ResponseHead`; both are
      testable by building a head, applying rules, and asserting — the same
      unit-test discipline as the load balancing part's algorithms and the health checks part's breaker
- [x] Four forwarded headers, each with a deliberate append-vs-overwrite choice:
      **`X-Forwarded-For` APPENDS** (`existing, client_ip`) — replacing would
      erase the upstream chain and *trusting* an inbound value would let any
      client forge its origin; appending is honest because the rightmost entry is
      the address we observed on the socket and cannot be forged (backends read
      XFF from the RIGHT). **`X-Real-IP` OVERWRITES** with the observed peer — a
      single-value header, so a forged `X-Real-IP: 9.9.9.9` must be replaced, not
      trusted. **`X-Forwarded-Host` / `X-Forwarded-Proto` set-if-absent** from
      `ctx.original_host` / `ctx.scheme`
- [x] Segment-aware path rewriting (`strip`, `prefix`) with **query preserved**:
      the `?query` is split off before prefix arithmetic and re-appended, so a
      `?` can never be mangled. `strip` only fires on a path-SEGMENT boundary —
      `strip=/api` turns `/api/users` into `/users` but leaves `/apixyz`
      untouched (remainder `xyz` has no leading `/`), matching nginx/Traefik.
      Stripping the whole path yields `/`, never `""` (an empty target is
      malformed HTTP)
- [x] Host rewriting with original capture: `host=backend.local` clobbers the
      `Host` header (remove-then-push, so exactly one Host survives — a duplicate
      Host is a smuggling vector), while `ForwardContext.original_host` — captured
      **before** any rewriting — feeds `X-Forwarded-Host`, so the backend still
      learns the client's real Host even after we rewrote it
- [x] Request/response header rules: `set-header` / `remove-header` on the request
      leg, `set-resp-header` / `remove-resp-header` on the response leg. Removals
      run before sets so a `(remove X, set X)` pair is order-independent
- [x] Protected-header guardrail: `set-header`/`remove-header` refuse
      `Content-Length`, `Transfer-Encoding`, `Connection`, and `Host`
      (case-insensitively) at **startup** with exit 1 — these are framing/routing
      headers the proxy manages; letting a rule touch them reopens smuggling and
      keep-alive-desync holes the core networking part closed. (`Host` has its own dedicated
      `host=` option, which is the safe way to set it.)
- [x] Route-spec `;option` grammar: options are severed on the first `;` BEFORE
      the `=TARGET` split, because option values contain `=` (`strip=/api`) — the
      naive order would swallow the target into the option string and mis-route.
      A route's options therefore cannot contain a literal `;`. `--no-forwarded`
      is a global flag clearing forwarded-injection on every route (applied even
      to the two friendly catch-all defaults, so the flag is never a silent no-op)
- [x] Fixed transform ordering in `apply_request`: (1) path rewrite, (2) Host
      rewrite, (3) forwarded injection, (4) explicit header rules LAST. Explicit
      rules run last so an operator can deliberately override an injected value
      (e.g. pinning `X-Forwarded-Proto: https` behind an external TLS terminator).
      The proxy's own framing re-declaration still runs after all of this, so a
      rewrite rule can never desync Content-Length/Transfer-Encoding
- [x] 99 unit tests (72 from the health checks part kept green; +27 for forwarded injection,
      append/overwrite, segment-boundary strip, query preservation, Host + XFH
      ordering, header rules, protected-header rejection, spec-option parsing)

**Verified end-to-end:** release binary driven against a python
echo backend on :9001 that reports the path and headers it received. **Four
forwarded headers** arrived exactly as designed: `x-forwarded-for: 127.0.0.1`,
`x-real-ip: 127.0.0.1`, `x-forwarded-host: example.com`, `x-forwarded-proto:
http`. **Append/overwrite:** sending `X-Forwarded-For: 1.2.3.4` + `X-Real-IP:
9.9.9.9` produced `x-forwarded-for: 1.2.3.4, 127.0.0.1` (appended, chain
preserved) and `x-real-ip: 127.0.0.1` (forgery replaced). **Rewrite +
ordering:** with `/api/**=...;strip=/api;host=backend.local;remove-resp-header=Server`,
a client GET to `/api/users?page=2` (Host `example.com`) reached the backend as
`"path": "/users?page=2"` (prefix stripped, query intact), `"host":
"backend.local"` (rewritten), and STILL `x-forwarded-host: example.com` (the
client's original Host — the end-to-end ordering guarantee), while the client's
response had no `Server` header. **`--no-forwarded`** produced 0 forwarded
headers. **Guardrail:** `;set-header=Content-Length:5` failed startup with
`exit=1` (`header "Content-Length" is managed by the proxy and cannot be
rewritten`). **Two extra regression checks passed:** on a live request with a
catch-all `strip=/api`, `/apixyz` reached the backend as `/apixyz` (NOT `/xyz`),
`/api/real` stripped to `/real`, and `/api` alone became `/`; and an
`--upstream 'pool=rr:...;health=/health'` (health checks `;` grammar) coexisted in the same
invocation with `/api/**=...;strip=...;host=...` (proxy headers `;` grammar) — both routes
served correctly, the two `;` grammars did not interfere.

**Run it:** `cargo run --release -- 127.0.0.1:8080 '/api/**=127.0.0.1:9001;strip=/api;host=backend.local;remove-resp-header=Server' '/=127.0.0.1:9000'`

## Middleware: what was built

- [x] `middleware/` **directory** (not one file): `mod.rs` (trait, `Chain`,
      `ReqCtx`, config parsing), `observe.rs`, `auth.rs`, `ratelimit.rs`.
      `rewrite.rs` was already 1022 lines and `balancer.rs` 1516; five
      middleware + a sharded limiter + config in one file would have been the
      biggest file in the crate on arrival.
- [x] **A synchronous two-phase trait**, deliberately NOT the textbook async
      `handle(req, next) -> Response`. `on_request` runs FORWARD through the
      chain; the exchange streams untouched (the core networking part's flat-memory guarantee
      intact); `on_response` runs in REVERSE. The onion's semantics without ever
      owning the response body — which is what lets it stay sync: no `async fn`
      in a trait object, so no `Pin<Box<dyn Future>>` and no `async-trait` dep.
      The async version would have needed an owned `Response`, forcing every
      body to buffer and pre-breaking the performance part.
- [x] **The reverse-order asymmetry**: when middleware *k* rejects,
      `on_response` runs for layers *k-1…0* only (the ones actually entered).
      A 401 from Auth still gets stamped with `X-Request-Id` and logged, while
      Authz never runs. `Chain::run_request` returns the rejecting index so the
      caller unwinds exactly the entered layers.
- [x] **Five middleware** in a fixed, in-code order (log → request-id →
      ratelimit → auth → authz): request-id (generate / honor-valid-inbound /
      replace-hostile, echoed onto the response), access log (one `key=value`
      line from `on_response`, so it sees final status + full duration), Basic +
      Bearer auth (constant-time compare, own ~40-line base64 decoder, 401 +
      `WWW-Authenticate`), require-user authz (403, NOT 401), and a token-bucket
      rate limiter.
- [x] **Rate-limit sits BEFORE auth** — a credential-guessing flood is refused
      by the cheap bucket check before any comparison runs. The knowledge base
      names this exact trade-off; we take the security side and document that
      per-user limits would need the opposite order.
- [x] **Token bucket keyed on the socket peer IP, never `X-Forwarded-For`** —
      the one unforgeable identity. Keying on XFF would let an attacker send a
      random value per request for unlimited throughput AND poison a chosen
      real IP's bucket. The proxy headers part took the same stance for `X-Real-IP`. State is
      16 `std::sync::Mutex<HashMap<IpAddr, Bucket>>` shards (an async mutex would
      buy a scheduler hop for a critical section that never awaits; one global
      mutex would serialize every request); lazy refill on access means no timer
      task and no sweeper; a full+idle bucket is evicted under a per-shard cap,
      and a full shard with nothing evictable fails OPEN. `allow(ip, now)` takes
      `now` as a parameter, so refill is testable without sleeping.
- [x] **Per-route config via an option partition.** `router.rs::resolve_route`
      splits the severed `;options` by key into the the proxy headers part set
      (`rewrite::L5_KEYS`) and the the middleware part set (`middleware::L6_KEYS`), hands
      each half to its own parser, and is itself the single arbiter of "unknown
      option" — so neither sub-parser has to know the other's keys and a typo
      still fails startup with one clear message. This is why `rewrite.rs`
      needed no change: only proxy headers keys ever reach it.
- [x] **Startup guardrails (exit 1), the the middleware part sibling of the proxy headers part's protected-header
      rejection:** `require-user` with no `auth=` (nothing could set the identity
      it checks), `rate=0`, `burst` without `rate`, unknown auth scheme,
      `basic:` without `user:pass`. `--no-request-id` / `--no-access-log`
      applied even to the catch-all defaults so the flags are never silent
      no-ops (the bug class `--no-forwarded` had to avoid).
- [x] **Chain runs AFTER routing** (the KB's lifecycle diagram puts middleware
      first, but per-route config forces the other order — you can't pick the
      chain before the route) **and BEFORE the balancer lease** (a rejection
      takes no lease, opens no backend socket, and never feeds the breaker).
      On both legs the chain wraps *outside* proxy headers, so an operator's explicit
      `set-resp-header` stays the final word over a middleware-injected header,
      and both stay before the framing re-declaration so nothing can desync
      Content-Length/Transfer-Encoding.
- [x] **Bounded rejection drain (64 KB).** A rejected request carrying a body
      must be drained before the connection is reused OR closed: unread bytes in
      the socket at `close()` make the kernel send a TCP RST, which can nuke the
      429/401 we just wrote. Within the cap the connection keeps alive (a 401 is
      a challenge — the client retries on the same connection); over the cap we
      send `Connection: close`.
- [x] 152 unit tests (104 from the proxy headers part kept green; +48 for chain ordering /
      reverse / short-circuit asymmetry, request-id, base64 + constant-time
      compare, auth/authz, token-bucket refill + eviction + concurrency, config
      parsing + partition, and the rejection drain).

**Verified end-to-end:** release binary against a python echo
backend on :9001. **Request-id:** present on every response, a valid inbound
`X-Request-Id` honored, a generated id otherwise (`18ca...-N` counter form).
**Auth:** 401 + `WWW-Authenticate: Basic realm="ferrum"` with no creds, 200 with
`-u admin:s3cret`, 401 with a wrong password. **Authz vs auth (403≠401):** on a
route with two valid creds but `require-user=admin`, `intern` authenticates but
gets **403**, `admin` gets 200, no creds gets 401 — three distinct statuses,
one per stage. **Rate limit:** flooding `/api` (burst 3) gave `200 200 200 429
429 …` with `Retry-After: 1`. **The ordering proof:** an unauthenticated flood
against `/admin` (auth + `rate=5/s`) returned **`401 401 401 401 401 429 429 429
429 429`** — five challenges drain the bucket, then rate-limit short-circuits
*before auth runs*, proving it sits outside auth. **Short-circuit cost nothing
downstream:** the backend logged zero hits for any 401/429 (only the 3 stripped
`/api`→`/x` successes and the health prober's `/health` appeared). **Drain +
keep-alive:** three pipelined `POST`s with bodies on one connection each got a
correctly-framed 429 (`Connection: keep-alive`, distinct id, right
Content-Length), so the body drain left no desync. **Startup guardrails:**
`require-user` without `auth`, `rate=0/s`, unknown scheme, and unknown option
each exit 1 with a clear message; `--no-request-id --no-access-log` produced an
empty chain on the default route.

**Run it:** `cargo run --release -- 127.0.0.1:8080 '/admin/**=127.0.0.1:9001;auth=basic:admin:s3cret;require-user=admin;rate=5/s' '/api/**=127.0.0.1:9001;strip=/api;rate=100/s;burst=200' '/health=127.0.0.1:9001' '/=127.0.0.1:9000'`

## Performance: what was built

- [x] **Per-`Server` idle-connection pool**, not per-`Upstream` or global.
      `Server` (already the home of `inflight`/`ewma_us`/`breaker`) gains
      `idle: Mutex<Vec<PooledConn>>`, a bounded LIFO stack. `std::sync::Mutex`,
      not `tokio::sync::Mutex` — the critical section is a `Vec::pop`/`push`
      with no `.await` inside, the same reasoning the middleware part's rate limiter used
      for its shard locks. Sharding by *server* is, if anything, more natural
      than the middleware part's hash shards: it's already the unit of concurrency the
      balancer fans requests across.
- [x] **Lazy idle-timeout eviction, no sweeper task.** `take_conn` pops from
      the back and discards anything past `POOL_IDLE_TIMEOUT`, walking
      further down the stack until it finds a live connection or the pool
      empties. A stale entry costs nothing until something actually tries to
      use it — the same "nobody pays until somebody looks" principle as the middleware
      part's lazy token-bucket refill. `return_conn` bounds the pool at
      `POOL_MAX_IDLE` by dropping the *new* connection on overflow, never
      evicting an existing one.
- [x] **`Conn<TcpStream>` is what gets pooled, not the raw socket** — buffer
      reuse "for free," the whole reason this design choice matters. A
      reused connection's read buffer comes back already allocated; no
      separate buffer-pool abstraction was needed.
- [x] **Five-condition `is_poolable` predicate**, pure and synchronous:
      not `BodyFraming::UntilClose`; backend didn't send `Connection: close`;
      backend spoke HTTP/1.1; the exchange had no I/O error; the connection's
      read buffer is fully drained. The fifth condition has no client-leg
      analogue — there's no pipelining on the backend leg (one request per
      checkout, wait for its response before sending another), so any
      leftover buffered bytes are backend misbehavior or a framing-accounting
      bug, never a next message worth preserving. Pooling them forward would
      leak stale bytes into the next checkout's response parsing — the same
      connection-desync bug class the core networking part closed on the client side.
- [x] **The ordering bug caught during planning, and kept out of the code.**
      Two of the five conditions (`backend_sent_close`, `backend_is_http11`)
      must be captured *immediately* after the response head is parsed, not
      read from `resp.headers`/`resp.version` at the point the pooling
      decision actually happens — by then, the client-leg framing block has
      already rewritten both fields for what the proxy tells the *client*,
      not what the backend actually sent. `is_poolable` takes plain `bool`s
      instead of the response head itself specifically so the caller cannot
      make this mistake inside the function — it has to capture the right
      values at the right time, at the call site. Every implementer and
      reviewer in this part's build independently re-verified this ordering
      by tracing the actual code, not trusting a comment.
- [x] **`BACKEND_RESPONSE_TIMEOUT`** wraps the response-head read with
      `tokio::time::timeout`, mirroring the existing `HEAD_READ_TIMEOUT`/
      `BACKEND_CONNECT_TIMEOUT` pattern. Closes a real gap: before this, a
      backend that accepted the connection and never responded blocked that
      connection task forever, with no client-visible error and no breaker
      signal. Now a hang is ejectable the same way a refused connect already
      was — `lease.mark_failure()` fires on expiry, and a 504 goes to the
      client. Bounds only time-to-first-byte, not total body-transfer time.
- [x] **The backend leg now asks for `Connection: keep-alive`**, not
      `close` — pooling can never find a live connection if every request
      tells the backend to close it. This alone doesn't decide poolability:
      `is_poolable` still independently checks the backend's *own* response
      `Connection` header, since a backend is free to ignore the invitation.
- [x] **Global CLI flags** `--pool-max-idle`, `--pool-idle-timeout`,
      `--backend-timeout`, following the exact `--hc-*` pattern. No per-route
      or per-upstream override — a deliberate scope decision (these are
      transport tuning, not routing policy), not an oversight. `PoolConfig`
      threads through `Upstream::build`/`from_spec_with_health` the same way
      `HealthConfig` already does.
- [x] 168 unit tests (152 from the middleware part kept green; +16 for the pool's LIFO/
      cap/idle-timeout mechanics, the poolability predicate's five independent
      conditions, the buffer-drain check, and the configured-vs-default pool
      bound).

**Verified end-to-end:** release binary against a real
`ThreadingHTTPServer` Python backend (a `BaseHTTPRequestHandler` defaults to
HTTP/1.0 unless `protocol_version` is set — a real trap this verification hit
and fixed in the test harness, not the proxy, before any of the following
checks would have shown pooling at all).

- **Connection reuse:** 5 requests on a keep-alive client connection produced
  1 backend accept, not 5; the proxy's log line tagged requests 2-5 `[pooled]`
  with response times dropping from ~1.3ms to ~0.5ms once the TCP handshake
  was skipped.
- **A backend's own `Connection: close` is honored per-request** while a
  sibling keep-alive route on the same backend still pools: two requests to a
  `/closeme` path (backend sends `Connection: close` every time) produced two
  fresh accepts, while `/` on the same backend pooled normally.
- **Pipelining is unaffected by pooling.** Two requests pipelined on one
  client connection produced two distinct, correctly-framed responses (each
  with its own `X-Request-Id`, correct `Content-Length`); the proxy's own log
  showed the *backend* connection from serving the first request reused
  (`[pooled]`) to serve the second.
- **Idle-timeout eviction is observable.** With `--pool-idle-timeout 3s`: a
  warm pool entry, followed by a 5-second gap with no traffic, followed by
  another request — that request showed no `[pooled]` tag and produced a
  second, fresh backend accept. The aged-out entry was discarded, not reused.
- **A hung backend (accepts the connection, never responds) produces a 504
  within `--backend-timeout`** (measured ~2.08s against a 2s configured
  timeout) **and the breaker ejects it** on the very next request — a repeat
  request returned an immediate 502 (0.04s) rather than hanging again,
  confirming `lease.mark_failure()` on timeout genuinely feeds the same
  passive breaker feed a refused connect already used.
- **Two test-harness bugs found and fixed during verification, not proxy
  bugs:** the default-HTTP/1.0 Python backend (above), and a hung-backend
  test script that reassigned its `conn` variable each `accept()` loop —
  letting the *health prober's* connection garbage-collect and RST the
  *client's* still-in-flight connection when both landed on the same
  never-responding backend. Neither affected the pool/timeout code under
  test; both were caught by tracing an unexpected result back to its actual
  cause rather than accepting a flaky number.

**Theory documented, not implemented** (matching how proxy headers and middleware handled
knowledge-base sections framed as explanation rather than code):

- **Async worker model.** the core networking part's existing task-per-connection design on
  Tokio, explained: why it sidesteps C10K (no per-connection thread, no
  per-connection stack-sized memory cost) versus Nginx's process+epoll model,
  and why Rust+Tokio gives event-driven behavior with task-shaped ergonomics
  instead of raw callback/epoll code.
- **Zero-copy / `splice()`/`sendfile()`.** Explained with the knowledge
  base's own caveat: an L7 proxy mostly can't use it for headers (it has to
  inspect them), and it needs measurement before reaching for it. No unsafe
  syscalls added — there is no benchmark yet showing the streaming copy loop
  (`Conn::copy_body_to`) is a bottleneck.
- **Lock contention**, using this part's own pool as the worked example
  rather than an abstract discussion: sharding per-`Server` (this part)
  versus one global `Mutex<HashMap<Addr, Vec<Idle>>>` is exactly the
  "shard the state" lesson — a busy backend's pool traffic never serializes
  behind an unrelated backend's pool traffic, because they're different
  mutexes entirely.
- **Request pipelining.** Verified, not built. `Conn::read_head`'s existing
  buffering already carries bytes past one request's boundary into the next
  (proven by the the core networking part test `preserves_pipelined_bytes_after_head`, and
  reconfirmed live above with pooling active). No pipelining exists on the
  *backend* leg and none was added — this proxy sends one request per
  checkout and waits for its response before sending the next.

## Security and TLS: what was built

- [x] **`tls.rs` — the one place this course stops building from scratch.**
      `rustls` + `tokio-rustls`, with the crypto provider pinned to **`ring`**
      rather than the `aws-lc-rs` default: a far lighter build with no
      cmake/NASM toolchain requirement. First new dependencies since the routing part's
      `regex`, and the knowledge base names hand-rolling crypto or certificate
      parsing as this part's mistake #1 — the failure mode is not a visible bug,
      it is a silent loss of confidentiality.
- [x] **core networking to performance run over TLS completely unchanged**, because the core networking part made
      `Conn<S>` generic over `S: AsyncRead + AsyncWrite + Unpin` instead of
      concrete over `TcpStream`, and `tokio_rustls::server::TlsStream` satisfies
      both. Seven parts later that single decision *is* this part's entire
      integration cost: `handle_client` and `serve_one` were the only two
      signatures pinning the concrete type. Generics rather than an
      `enum Stream { Plain, Tls }` — this is the hottest loop in the program and
      an enum would cost a match on every read and write; the price is two
      monomorphized copies in the binary, the right trade for a proxy.
- [x] **The handshake runs INSIDE the spawned task, never in the accept loop.**
      The most important decision in the part, and it is about our code, not
      rustls. Awaiting `acceptor.accept()` in the accept loop would let one
      client that connects and sends a single `ClientHello` byte stall *every*
      new connection process-wide — a one-attacker, one-line total denial of
      service that would pass every functional test, because a proxy serving one
      client at a time still works perfectly. The core networking part's own comment on that loop
      already stated the rule ("anything slow in this loop delays every new
      client"); TLS is where breaking it becomes catastrophic rather than slow.
- [x] **`TLS_HANDSHAKE_TIMEOUT` (10s)** — the TLS-layer analogue of the core networking part's
      `HEAD_READ_TIMEOUT`, and not optional: without it slowloris simply moves
      one layer down. A connection stuck mid-handshake never produces a request
      head, so the head deadline never *arms*, let alone fires. Deliberately
      tighter than the 30s head deadline — a handshake is a fixed small number
      of round trips with no user think-time in it.
- [x] **mTLS as three modes** (`off`/`optional`/`required`) via
      `WebPkiClientVerifier` against `--tls-client-ca`. `optional` exists because
      it is the only safe migration path: enable it, watch which callers actually
      present certificates, *then* flip to `required`. Going straight to
      `required` on a live listener is an outage. A misspelled mode is a startup
      error, never a silent downgrade — quietly reading `requried` as `off` would
      disable client authentication on a listener whose operator believes it is
      enforced.
- [x] **Four startup guardrails, both directions of the trap** (exit 1, the
      Proxy headers and middleware discipline): cert without key, key without cert, client-auth with
      no CA to validate against, and — the inverse, easier-to-miss one — a CA
      supplied while client-auth is off, where the bundle would be loaded, never
      consulted, and read as enforcement to whoever wrote the config. TLS is
      built **before** `bind`, so a bad certificate fails with no socket ever
      opened.
- [x] **`security.rs` — armoring, answering this part's threat table.**
      `ConnLimiter` gives a global ceiling plus a per-source-IP cap, checked
      before the spawn (the check has to be cheaper than the attack). This is the
      piece the core networking part's per-connection deadline *cannot* provide: a deadline does
      not help when the attacker simply opens more connections. Released by
      `Drop` on an RAII guard — the the load balancing part `Lease` pattern, for a sharper
      version of the same reason: a connection ends on many paths (clean close,
      parse error, head timeout, failed handshake, a task unwinding from a
      panic), an explicit `release()` will eventually be missed on one, and a
      leaked *connection slot* is permanent where a leaked in-flight count merely
      biases least-connections.
- [x] **Three subtleties in the limiter that a naive version gets wrong.**
      (1) The global claim uses `fetch_update`, not `load`-then-`fetch_add`, so
      two accepts cannot both observe `total == max - 1` and both proceed —
      unlike the health checks part's breaker counters, where a lost increment merely delays a
      state change, a lost increment here means the ceiling does not hold.
      (2) A per-IP refusal **rolls back** the global claim it already made,
      otherwise a source hammering its own cap would leak the global counter to
      exhaustion and take the whole listener down — the refusal path becoming the
      outage. (3) The map entry is *removed* when a source's last connection
      closes, not left at zero, or the map grows one permanent entry per address
      ever seen: a slow memory leak reachable by a source-address scan.
- [x] **Hand-rolled CIDR allow/deny**, no new dependency (the practice this
      project already follows for FNV-1a in load balancing, duration parsing in health checks, base64
      and constant-time compare in middleware). Matched against the **socket peer
      address only**, never `X-Forwarded-For` — the proxy headers part took this stance for
      `X-Real-IP` and the middleware part for the rate-limit key, and this is the third time:
      a deny list keyed on something the client controls is not a deny list.
      Deny beats allow (a broad `--allow-cidr 10.0.0.0/8` must not silently
      re-admit a host the operator just banned) and a non-empty allow list is
      default-deny (otherwise `--allow-cidr` is a no-op).
- [x] **IPv4-mapped normalization at the edge.** A listener on `[::]` reports an
      IPv4 client as `::ffff:203.0.113.7`. Without collapsing that once, at the
      edge, an operator's perfectly reasonable `--deny-cidr 203.0.113.0/24`
      matches nothing — a deny list that appears configured and enforces
      *nothing*, which is the worst available failure mode for this feature.
- [x] **A denied connection is closed with no response — deliberately not 403,
      reversing the design doc.** nginx's `deny` does answer 403, so 403 was the
      obvious default and is what the spec originally said. But on a TLS listener
      the proxy cannot send any HTTP status without first completing a handshake,
      and handshaking for an address already refused means spending an
      RSA/ECDHE operation on the attacker's behalf — turning the cheapest
      rejection in the system into one of the most expensive. Both alternatives
      were worse: 403 on plaintext but drop on TLS means one config behaving two
      ways depending on a flag, and handshake-then-403 everywhere is a DoS
      amplifier. The connection limits shed load the same way, so the two gates
      stay consistent.
- [x] **Body caps enforced WHILE streaming**, never buffer-then-check — this
      part's named mistake #1 ("the damage is done"). The core networking part's windowed copy
      loop is what makes the correct version cheap: a loop already sees every
      byte, so enforcement is a running total and a comparison, not a new
      mechanism. The framings are deliberately asymmetric: a declared
      `Content-Length` is knowable before any byte moves, so an over-cap request
      is refused with **413 before routing, before the middleware chain, and
      before any backend socket opens** — strictly better than
      stream-and-abort, since the client gets a clean answer and the backend is
      never contacted. `Chunked` has no declared size, so mid-stream at a chunk
      boundary is the *only* possible enforcement point, and by then the head is
      already at the backend: that exchange is unsalvageable by construction and
      closes both legs.
- [x] **The chunked cap counts decoded payload, not wire bytes.** Framing
      overhead is attacker-controlled — a million 1-byte chunks carry a megabyte
      of framing around a megabyte of data — so a wire-byte cap would reject
      honest large-chunk requests while admitting pathological small-chunk ones.
      The overhead is separately bounded by `read_line`'s buffer check.
- [x] **`BodyCopy { Done { reusable }, TooLarge }` instead of
      `io::Result<bool>`.** "Too large" is not an I/O error and must not be
      handled like one: the socket is healthy, the client is well-behaved by
      TCP's standards, and the right answer is a specific HTTP status rather than
      a dropped connection with a logged errno. A distinct variant forces the
      caller to decide — a `?` cannot silently swallow a limit breach into the
      generic error path, which is exactly the property wanted at a security
      boundary.
- [x] **Header count capped at 431** (RFC 6585). The core networking part's 16 KB
      `MAX_HEAD_BYTES` bounds head *size* but not field *count*: ~8,000 one-byte
      header lines fit inside that budget, and every one multiplies the linear
      header scans this proxy performs per request (routing, hop-by-hop
      stripping, rewriting, framing, the middleware chain). Checked before
      routing, so the work is refused before it starts.
- [x] **Filled the the proxy headers part seam.** `proxy.rs` had carried
      `scheme: "http", // the security and TLS part sets "https" after TLS termination` since
      The proxy headers part; `X-Forwarded-Proto` now reports what the client actually spoke.
      It is the *listener's* scheme, never a client-supplied hint — a backend
      gating secure cookies or redirect-to-HTTPS on that header must be reading
      an observation, not an assertion.
- [x] **Secure defaults.** TLS is opt-in (every the core networking part–7 invocation still
      works untouched), but the armoring half is ON by default with safe values:
      an unbounded listener is a memory-exhaustion primitive, not a neutral
      default. rustls gives no path to SSLv3 or TLS 1.0/1.1 at all — that
      absence is the strongest form of "the config a lazy user gets must be the
      safe one," a config where the unsafe option cannot be typed. Plus a
      warning when a private key is readable beyond its owner (warn, not refuse:
      key material legitimately arrives group-readable from plenty of secret
      managers, and a proxy that will not start over a permission bit it merely
      dislikes is one operators route around).
- [x] 214 unit tests (168 from the performance part kept green; +13 `tls`, +26 `security`,
      +7 `proxy` body-cap). Release build holds the exact 4-warning baseline —
      and the two dead-code warnings this part introduced were resolved by
      **making the methods real** rather than by `#[allow(dead_code)]`:
      `in_flight` now reports the in-flight count on every refusal line (the
      number that distinguishes "one abusive source" from "genuinely at
      capacity"), and `is_empty` suppresses the banner's access line when no
      policy exists.

**Verified end-to-end:** release binary against a
`ThreadingHTTPServer` echo backend on :9001, with a self-signed server
certificate (SAN `DNS:localhost,IP:127.0.0.1`) and a separate test CA issuing a
`clientAuth` certificate for the mTLS checks.

- **TLS termination:** `curl https://localhost:8443/hello` → 200 relayed to the
  backend, banner reporting `(https)` and `TLS1.3+1.2, client-auth=Off`.
- **The the proxy headers part seam:** the backend received `x-forwarded-proto: https`
  alongside `x-forwarded-for`, `x-real-ip`, and `x-forwarded-host` — the whole
  point of threading `scheme` through.
- **mTLS `required` both ways:** no client certificate → handshake refused with
  `tls handshake failed: peer sent no certificates`; a CA-issued client
  certificate → 200, request served.
- **413 and 431:** with `--max-body 100 --max-headers 5`, a 50-byte body → 200,
  a 500-byte body → `413 Payload Too Large`, 12 headers →
  `431 Request Header Fields Too Large`.
- **Rejections cost the backend nothing:** a baseline-versus-after hit count
  across one 413 and one 431 showed the backend saw *only* the two measurement
  probes — zero rejected requests reached it.
- **CIDR both semantics:** `--deny-cidr 127.0.0.0/8` refused our connection
  (`refused: address not permitted`); `--allow-cidr 10.0.0.0/8`, which excludes
  us, *also* refused — confirming a non-empty allow list is default-deny rather
  than merely additive.
- **Connection cap and slot reuse:** with `--max-conns-per-ip 3`, six
  slowloris-shaped connections gave exactly 3 held and 3 refused, each refusal
  logged with the in-flight count; after closing them a fresh request returned
  200, proving `Drop` released the slots.
- **The accept-loop guarantee, measured:** with **three handshakes deliberately
  stalled** (one TLS record byte, then silence), a real client was served in
  **0.03s**. This is the part's central claim and the one thing a unit test
  cannot check.
- **The handshake deadline fires:** a stalled connection was closed at exactly
  **10.0s** with `tls handshake timed out after 10s`.
- **Backward compatibility:** the the core networking part shorthand
  `rproxy LISTEN BACKEND` → 200 unchanged; and an invocation combining health checks
  `--upstream …;health=`, proxy headers `;strip=`, middleware `;rate=`, and performance `--pool-max-idle`
  served correctly with `/api/users` still arriving as `/users`.
- **All 8 startup guardrails** exit 1 with a specific, actionable message.
- **A verification bug worth recording.** The first guardrail run reported all
  four cases exiting 1 and *looked* like a pass. It was not: unquoted `$args` in
  **zsh does not word-split** (unlike bash), so each flag pair arrived as one
  argument, fell through to the route-spec arm, and exited 1 with `route spec
  missing '=TARGET'` — the right exit code for entirely the wrong reason. Caught
  by reading the error text instead of the exit status, and re-run through a
  shell function taking `"$@"`. The performance part's verification hit this class twice (a
  Python backend defaulting to HTTP/1.0, a test script whose `accept()` loop let
  the health prober's socket garbage-collect and RST the client's); the standing
  lesson is that **a passing test harness is itself untested code.** Separately,
  one new unit test wrote 200 KB into `conn_with`'s 64 KB duplex and deadlocked
  the suite — the test's bug, not the proxy's; reduced to 32 KB, which still
  exercises the multi-window path.

**Run it (TLS):** `cargo run --release -- 127.0.0.1:8443 --tls-cert server-cert.pem --tls-key server-key.pem '/=127.0.0.1:9001'`

**Run it (mTLS + armoring):** `cargo run --release -- 127.0.0.1:8443 --tls-cert server-cert.pem --tls-key server-key.pem --tls-client-ca ca-cert.pem --tls-client-auth required --max-conns-per-ip 32 --max-body 1m --deny-cidr 203.0.113.0/24 '/=127.0.0.1:9001'`

## OS internals: what was studied

Theory part. **No production code changed** — that is the correct outcome, not a
shortfall: Core networking to security and TLS already run on this machinery, so the work was reading the
existing code through a lower lens rather than adding to it. Full write-up in
[`docs/os-internals.md`](docs/os-internals.md).

- [x] **The problem, precisely stated.** A blocking `read()` parks the calling
      thread, so thread-per-connection at 10k connections means 10k stacks and a
      scheduler that does nothing but context-switch — the C10K problem. The fix
      is to change the question from "give me data on THIS socket, I'll wait" to
      "here are 10,000 sockets, wake me when ANY has data." Two ingredients:
      `O_NONBLOCK` sockets and a kernel readiness API. **Ferrum never sets
      `O_NONBLOCK` itself** — Tokio does it for every `TcpStream`/`TcpListener`,
      which is the first thing the abstraction hides.
- [x] **The readiness-API evolution, and why one line of it matters.**
      `select()` (1983, O(n) scan, ~1024 FD cap) → `poll()` (1986, O(n), no cap)
      → `epoll`/`kqueue` (2002/2000, **O(ready)**) → `IOCP`/`io_uring`
      (completion-based: "tell me when it's DONE" rather than "tell me when I
      may read"). The O(n)→O(ready) transition is the entire ballgame: with
      `select`, 9,999 idle connections cost work on *every* wait; with `epoll`,
      they cost nothing until they have data. That single property is why 10k
      idle connections are cheap and why C10K dissolved.
- [x] **What is actually running on this machine**, verified rather than assumed:
      `Darwin 25.6.0 arm64` → **`kqueue`, not `epoll`**. Every mental model in
      the knowledge base is written around epoll because Linux is where proxies
      deploy, but the code exercised locally is the BSD path. Reactor is
      **`mio 1.2.2`** — a *transitive* dependency, present in `Cargo.lock` and
      never named in `Cargo.toml`. Runtime is `tokio 1.53.1` with
      `features = ["full"]`, hence the **multi-threaded** scheduler and **8
      worker threads** (`hw.ncpu = 8`).
- [x] **The full path from `.await` to `kevent`**, traced through this proxy's
      own code rather than a toy example: `serve_one` → `client.read_head()` →
      `self.stream.read(&mut self.buf[self.filled..])` → non-blocking `read()`
      **attempted immediately** (the fast path — data already in the kernel
      returns with no reactor involvement at all, so async is not "always slower
      by a scheduler hop") → on `EWOULDBLOCK`, register a `Waker` and return
      `Pending` → executor runs other tasks and steals across workers → kernel
      delivers bytes → `kevent()` returns → `waker.wake()` → re-poll, and **the
      state machine resumes exactly at the await point** with every local intact,
      because those locals are fields of the compiler-generated struct.
- [x] **The load-bearing consequence:** an `async fn` is inert until polled.
      There is no thread behind an un-awaited future; constructing one does no
      work whatsoever. This is the single point that most often survives eight
      parts of async programming as a misconception.
- [x] **Ferrum's whole concurrency structure is three `tokio::spawn` sites:**
      `main.rs:291` (one task per connection), `health.rs:25` (one prober per
      upstream), `health.rs:70` (one task per concurrent probe). Task-per-
      connection is what sidesteps C10K here — a task is a heap state machine
      scheduled onto one of 8 workers, not a thread, so 10k connections means
      10k parked state machines and not 10k stacks. The core networking part made that choice
      before the project had any vocabulary to justify it; this part supplies
      the vocabulary.
- [x] **The await map, and the design decision hiding in it.** Counting `.await`
      in code (excluding the comment mentions that inflate a naive `grep` here by
      ~5%): **72 production, 61 test.** Only **three of thirteen files** contain a
      production `.await` — `proxy.rs` (57), `health.rs` (10), `main.rs` (5).
      Everything else is synchronous code merely *called from* async contexts.
      `balancer.rs` is the sharpest case: 1,750+ lines of seven balancing
      algorithms, a three-state breaker, and a LIFO connection pool with **zero**
      production await points (its 13 are tests building real `TcpStream` pairs).
- [x] **Four parts independently made the same optimization without naming it.**
      Core networking put parsing in `http.rs` as functions over byte slices; proxy headers made
      `rewrite.rs` pure transforms over head structs ("no sockets, no async, no
      I/O"); middleware deliberately rejected the textbook `async fn handle(req, next)`
      middleware trait; security and TLS kept `tls.rs` to config construction with the
      handshake `.await` in `main.rs`. Read through this part's lens all four are
      one decision: **keep the generated state machine small.** Every `.await` in
      a function makes every live local a field of its future, which is why
      `serve_one` being long is tolerable but an async `rewrite.rs` would not
      have been.
- [x] **The cardinal sin, audited rather than asserted.** Blocking a worker costs
      12.5% of capacity here and shows up as an unexplained p99 spike; blocking
      all 8 is a hang. Three classic causes, each checked against the tree:
      **(1) Locks across `.await` — structurally impossible.** Every production
      function that takes a lock (`take_conn`, `return_conn`, `try_acquire`,
      `release`, `RateLimiter::allow`) is a plain `fn`, not an `async fn`. Since
      `.await` cannot appear in a non-async fn, **the compiler enforces this**
      rather than a review convention. Middleware, performance, and security and TLS each wrote a comment
      explaining their `std::sync::Mutex` choice; that signature list is the proof
      those comments are still true. Corroborating: `tokio::sync` appears in this
      codebase **only inside comments explaining why it is not used**, and
      `spawn_blocking` and `thread::sleep` appear zero times.
      **(2) Synchronous `std::fs` — present but harmless:** `tls.rs` reads
      certificates in `TlsArgs::build()`, which `main.rs` calls *before*
      `TcpListener::bind`, so it runs once at startup with no request work to
      starve. Security and TLS ordered it that way to fail before announcing a listener; the
      async-hygiene benefit is a coincidence, and is recorded as one rather than
      claimed as foresight.
      **(3) CPU-bound work — one real instance, safe for a non-obvious reason:**
      `router.rs:53` runs `re.is_match(path)` on the worker for every `~regex`
      route. In nginx or any PCRE-based proxy this is a live DoS vector, since
      catastrophic backtracking turns one crafted path into seconds of frozen
      worker. It is safe here only because Rust's `regex` crate has **no
      backtracking and guarantees linear time** — the blowup is not expressible.
      The safety comes from a the routing part dependency choice, and swapping that crate
      for a backtracking engine would silently reintroduce the vulnerability.
- [x] **nginx, read back fluently.** One master process forks N single-threaded
      workers; each runs `epoll_wait` in a loop; connection state lives in
      hand-written C structs; `SO_REUSEPORT` spreads accepts. **Tokio and nginx
      are the same architecture wearing different clothes** — the difference is
      who writes the state machines, nginx's authors by hand or Rust's compiler
      for free. One asymmetry worth naming: nginx is process-per-core with no
      shared mutable state, so it has no lock-contention problem at all, while
      Tokio's threads-per-core model is exactly why middleware, performance, and security and TLS each needed a
      sharding decision. Ferrum pays a cost nginx does not, and buys a route
      table and connection pool shared across all cores with no IPC.

### Two findings this reading turned up — recorded, not fixed

1. **Backend addresses are re-resolved on every connect.** `Server.addr` is a
   `String` (`balancer.rs:402`), and startup validation (`balancer.rs:973`) checks
   only the *shape* — non-empty host, port parsing as `u16` ≥ 1 — then keeps the
   string. So `TcpStream::connect(&addr)` (`proxy.rs:853`) goes through
   `ToSocketAddrs` on every pool miss. For `127.0.0.1:9001` that parse is trivial;
   for a DNS name like `api.internal:8080`, which the shape check happily accepts,
   it is a `getaddrinfo`. Tokio routes that onto its blocking pool rather than a
   worker, so no core freezes — but it consumes a blocking-pool thread per connect
   with **no DNS caching and no TTL awareness**. The performance part's pooling hides most of
   it (a pool hit skips `connect` entirely), which is why it has never surfaced.
   Not fixed because the obvious fix is wrong: resolving once at startup breaks
   DNS-named backends that move, and the correct answer is a TTL-aware resolver
   cache — real work that deserves its own part, not a theory-chapter aside.
2. **The runtime's shape is entirely implicit.** 8 workers, a work-stealing
   multi-threaded scheduler, and a blocking pool all exist purely because
   `#[tokio::main]` defaults to them. Nothing in the codebase mentions any of it,
   and `features = ["full"]` points the wrong way — it reads as "give me
   everything" rather than "select the multi-threaded scheduler." This matters the
   first time anyone tunes the proxy, because worker count is a real dial and it
   is currently invisible. Not changed, because changing a default with no
   benchmark behind it is precisely the "measure, don't guess" mistake the performance part
   warned about — and there is still no benchmark.

**Explicitly not done:** no `io_uring` experiment (Linux-only; this machine is
kqueue), no runtime tuning (no benchmark to justify it), no DNS caching (a
feature, not a theory aside), no `spawn_blocking` added for symmetry, and no
benchmarks — the missing `wrk`/`oha` baseline stays the performance part's recorded debt
rather than being quietly reassigned here.

## Observability: what was built

Observability: the three pillars (logs, metrics, traces), from scratch. Design
at [`docs/design/observability.md`](docs/design/observability.md).
The knowledge base frames the part as the 3 a.m. question — "the site is slow"
must resolve to *which backend, which route, which percentile* in 30 seconds.

- [x] **Zero new dependencies, and that was the design's first decision.** The
      lessons of this part ARE the internals — the Prometheus text format, why
      histograms are pre-allocated buckets rather than stored samples, why
      counters must be atomics — and the `metrics`/`tracing` crates make
      exactly those invisible. Unlike the security and TLS part's crypto, nothing here is dangerous to
      hand-roll: a wrong bucket is a wrong number on a graph, not a hole. The
      KB recommends the `tracing` crate because spans follow tasks across await
      points; that solves a problem Ferrum does not have — OS internals established the
      whole request lifecycle lives in ONE task, so a timing struct passed down
      the call path does the same job with zero magic. `Cargo.toml` still
      reads: regex (routing), rustls family (security and TLS), everything else ours.
- [x] **`metrics.rs` — the registry, built like the pool it instruments.** The
      Performance rule applied to our own instrumentation: no mutex, no allocation at
      record time. Counters are `AtomicU64` labeled by status *class*
      (`code="2xx"`, 5 values) × upstream — label sets fixed at startup from
      declared config, never from the request, because a path label would be
      an attacker-controlled cardinality bomb (`curl /$(uuidgen)` allocating
      series forever). `UpstreamId` pre-resolves the name→slot lookup once per
      request so recording is pure index+`fetch_add`. The histogram stores each
      observation in exactly ONE of 9 fixed buckets; the cumulative `le`
      semantics Prometheus requires are computed at *scrape* time (`snapshot`),
      because scrapes are ~1/15 s and observations are thousands/s — do the
      O(buckets) work on the rare path. `sum` is integer micros because there
      is no atomic f64. `Ordering::Relaxed` everywhere, with the "why that
      never loses an increment" argument in the module docs — and a 8-thread ×
      10k-increment hammer test backing the claim, same pattern as the middleware part's
      sharded limiter test. Never-touched series are elided from `render()`
      rather than emitted as zeros.
- [x] **`logging.rs` — the error log, and the access/error split.** One
      stdout stream for machines (JSON access log), one stderr stream for
      humans (leveled error log) — independently redirectable, which is the
      entire reason the split exists. Hand-rolled `error!`/`warn!`/`info!`/
      `debug!` macros over a global `AtomicU8` level (`--log-level`, default
      info): the macro checks the level BEFORE evaluating its arguments, so a
      suppressed `debug!` costs one atomic load, not a thrown-away `format!` —
      that gating IS the performance story of log levels. The per-request
      routing/rewrite/pick diagnostics that previously printed unconditionally
      on every request (priceless while building routing to security and TLS, noise in operation)
      are now `debug!` and silent by default. RFC 3339 UTC timestamps via
      Howard Hinnant's `civil_from_days` (~15 lines, verified against Python
      at three fixed points including a century non-leap boundary) rather than
      a `chrono` dependency.
- [x] **`observe.rs` — the access log goes JSON.** One object per line, emitted
      by the same outermost-middleware `on_response` as before:
      `ts` (wall-clock, for cross-system correlation) + `dur_ms`/`route_ms`/
      `connect_ms`/`ttfb_ms` (monotonic-derived — never mix the two clocks'
      jobs), status, upstream/backend, user, `pooled`, `rejected_by`. The middleware
      log-injection lesson upgraded for the format change: in a JSON log an
      unescaped `"` in the attacker-controlled target doesn't just forge a
      line, it forges *fields* — and a raw control byte makes the line
      unparseable, silently dropping it from every `jq` query, which is an
      attacker's favorite outcome. RFC 8259 escaper on every dynamic value;
      keys are static. Stage timings are `null` (not 0, not -1) when the
      request died before the stage — zero is a legitimate measurement (a pool
      hit connects in ~0 ms) and a sentinel would poison aggregation.
      `--log-plain` keeps the old `key=value` line for eyeball debugging.
- [x] **`proxy.rs` — timing capture + the recording discipline.** The clock
      starts AFTER `read_head` returns, not before: on a keep-alive connection
      the head-read spends its life waiting for the client to *decide* to send
      another request, and folding that think-time in would make every
      keep-alive connection look slow. Stamps at route-matched,
      backend-in-hand (dialed or pooled), response-head-parsed (the honest
      TTFB from where we sit), and completion. `requests_total` is recorded at
      **every** exit path — 431/413/400 pre-route (as `upstream="-"`), 404,
      middleware rejections (double-counted into `rejected_total{by=...}`
      deliberately: "how many 429s" and "which layer is rejecting" are
      different questions), 502/504 connect failures, and the one success-path
      record placed AFTER the last body byte flushes — a duration that stopped
      at the response head would hide the transfer time of a slow client or a
      huge body. Requests that die mid-exchange via `?` are NOT in
      `requests_total` (that series means "the client got an answer"); the
      error log and breaker carry the deaths.
- [x] **`admin.rs` — the admin plane is a different socket.** `/metrics` and
      `/health` on their own listener (`--admin ADDR`, no default, docs say
      `127.0.0.1:9100`): `/metrics` leaks route names, backend addresses, and
      error rates — reconnaissance gold — so exposure is an explicit operator
      choice, a backend legitimately serving `/metrics` is never shadowed, and
      the main listener's routing is untouched. This is Envoy's admin port and
      HAProxy's stats socket. Deliberately tiny: reuses the battle-tested
      Core networking parser (a second hand-written one is a second bug surface) and
      nothing else — no routing, no middleware, no keep-alive, one request per
      connection, `Connection: close`, a whole-exchange 5 s deadline (not
      exempt from slowloris thinking), 404 with no path echo. Bound in `main`
      before the banner so a bad `--admin` address fails startup with exit 1,
      same posture as the security and TLS TLS guardrails. `/health` reports the PROXY's
      own liveness with an upstream summary — and stays HTTP 200 even when
      `"status":"degraded"` (some upstream has zero healthy servers), because
      a supervisor that restarts Ferrum when a *backend* dies makes the outage
      worse; the health checks part's breaker owns backend health.
- [x] **`main.rs` — wiring.** Registry built from declared upstream names
      (config-shaped, the production features hot-reload seam recorded in `metrics.rs` docs);
      `ConnGauge` RAII guard on every connection task (inc on accept, dec on
      `Drop` through every exit path incl. failed TLS handshakes — the gauge
      cannot leak upward, same discipline as the security and TLS part's limiter slot); three new
      flags (`--log-level`, `--log-plain`, `--admin`) plus the banner line.
- [x] **230 unit tests** (214 from security and TLS kept green, +16): histogram bucket
      boundaries (a value exactly on an edge), cumulative render + `+Inf` ==
      `_count`, status-class clamping (0 and 999 don't panic — metrics must
      never take the process down), rejection attribution incl. the `other`
      fallback for a future middleware nobody registered, label escaping, the
      concurrency hammer, part gating, RFC 3339 fixed points, JSON escaping
      of a field-forging target, `null`-vs-`0.0` stage timing, `/health` JSON
      shape ok + degraded (breaker tripped the health checks way).
- [x] **Live verification, all green:** JSON log parses under `jq` (`select(.status==401)`
      filter works); stage timings show `connect_ms:0.0` + `"pooled":true` on
      keep-alive reuse and `null`s on an auth rejection that never routed;
      `/metrics` shows correct 2xx/4xx/5xx class counts, `rejected_total{by="auth"}`,
      cumulative buckets, and elided zero-series; `/health` walked
      ok(2/2) → ok(1/2) → degraded(0/2, still HTTP 200) → recovered as backends
      were killed and revived, matching WARN connect-failures and INFO breaker
      transitions in the error log; admin 404/405 behave; `/metrics` on the
      MAIN listener proxies to the backend (isolation proof); `--log-plain`
      emits the old line; `--log-level debug` brings back the per-request
      diagnostics. One harness bug (not the proxy's): a `pkill -f` pattern of
      `127.0.0.1.*9002` matched the *proxy's own command line* (its args
      contain the backend list) and killed it mid-test — killed by listening
      port via `lsof -sTCP:LISTEN` thereafter; the performance / security and TLS "the harness is
      untested code" lesson strikes a third time.

## Caching: what was built

Caching: the proxy becomes a shared RFC 9111 cache. Design at
[`docs/design/caching.md`](docs/design/caching.md).
The KB's framing: the fastest backend request is the one you never make —
and the job is to *honor* HTTP's caching contract, not invent one.

- [x] **Zero new dependencies, again — and the KB blessed the shape.** The
      classic O(1) LRU (hash map into a doubly-linked recency list) is
      "famously miserable" in safe Rust because aliasing+mutation is exactly
      what the borrow checker rejects — and it is right; LRU aliasing bugs
      are real CVEs in C. The KB's own listed alternative is what concurrent
      production caches do anyway: **a sharded map with approximate LRU**.
      That is the middleware part's 16-shard rate limiter idiom with a bigger value type.
      Eviction scans one shard for the oldest `last_used` — O(shard) on the
      insert-when-full path only; the hit path pays a hash, a short lock, an
      `Instant` store. A true recency list would optimize nanoseconds at the
      cost of `unsafe` or an arena.
- [x] **`cache.rs`, two sections in one file.** Storage (`Cache`/`Shard`/
      `Entry`) knows nothing about HTTP; semantics (`freshness_from_headers`,
      `etag_matches`, `Key::build`) are pure functions that know nothing
      about locking; `proxy.rs` composes them. Doubly bounded per shard
      (bytes = the real bound, entries = a metadata bound). TTL is lazy — no
      sweeper task (OS internals counted three spawn sites; a fourth would buy memory
      reclamation seconds earlier), and an expired entry with a validator is
      not garbage but a *revalidation candidate*. Bodies are `Arc<[u8]>`: a
      hit is a refcount bump, eviction racing a streaming hit is deferred by
      the refcount, no lock anywhere near an `.await`.
- [x] **The cache key — the part's one dangerous decision.** The KB: getting
      the key wrong is how caches leak one user's data to another, the worst
      bug class in the part. Key = route index + method + ORIGINAL
      (pre-rewrite) host + target + each `Vary`-named header's value from
      THIS request (absent = empty string, its own variant per RFC 9111
      §4.1), names lowercased and sorted. The hash only picks the shard —
      **full struct equality decides the lookup**, so a collision degrades to
      a miss, never to the colliding entry. `KeyInput` snapshots the
      pre-rewrite request because the cache is consulted twice per exchange
      (lookup before the proxy headers rewrite, store after the response) and `req` is
      mutated in place between the two.
- [x] **Vary needs two probes, and the second is the point.** The caller
      cannot know which request headers belong in the key until a stored
      response says so. Probe 1 uses the vary-less key; for varying resources
      that slot holds a tiny *index entry* recording WHICH headers matter
      (`vary_names`); probe 2 rebuilds the key with this request's values for
      those names. Live-verified: `Vary: Accept-Encoding` stored gzip and
      plain variants separately and served each requester its own.
- [x] **Semantics, the confusables handled by name.** `no-store` = never
      write; `no-cache` = store but revalidate before EVERY use (zero TTL +
      validator — without a validator, don't store); `private` = the browser
      may cache, a SHARED cache must not, and we are the shared cache the
      directive was written for; `s-maxage` beats `max-age` because
      shared-cache-specific TTL is its entire purpose. Status gate 200/301/
      404 (absence is an answer; caching it shields against retry storms on
      dead links). `Set-Cookie` = user-specific, full stop. Request
      `Authorization` bypasses the cache entirely (no read, no write, not
      even an X-Cache header). Route default TTL applies ONLY when the
      response carries a validator — invented freshness must at least be
      checkable.
- [x] **Placement in `serve_one`: after middleware, instead of the lease.**
      A cached response must never bypass auth or rate limiting — a 401'd
      client gets no cache read at all. A fresh hit skips the balancer lease
      entirely: no socket, no breaker traffic, no inflight count. The hit
      then runs the SAME client-leg pipeline as a forwarded response
      (middleware response phase, proxy headers rules, framing), so cached and forwarded
      responses are indistinguishable except for `X-Cache` and `Age` — both
      set BEFORE the chain/proxy headers passes so an operator's explicit rule keeps the
      last word (the proxy headers part's ordering principle, third appearance).
- [x] **Revalidation, both legs.** Proxy→origin: a stale entry turns the
      outbound request conditional (`If-None-Match`, else
      `If-Modified-Since`); a 304 re-stamps the entry (TTL from the 304's own
      Cache-Control, else route default) and serves the cached body —
      live-verified as `X-Cache: REVALIDATED` with the origin hit count
      frozen at 1. Client→proxy: a client `If-None-Match` matching the
      entry's ETag gets **304 with no body** straight from the proxy (weak
      comparison: strip `W/`, octet-exact, honor `*`). Client-side
      `If-Modified-Since` is a recorded scope cut — it needs HTTP-date
      parsing and the ETag path answers the same question better wherever an
      ETag exists; `Entry` still keeps Last-Modified for the origin leg,
      where the ORIGIN does the comparing.
- [x] **The body tee.** The cache must capture streamed bodies without
      breaking the core networking part's flat-memory guarantee. `TeeWriter` wraps the client-side
      sink inside the existing `copy_body_to` loop — every byte is touched
      exactly once, the capture buffers only what the wire accepted, and
      outgrowing `--cache-max-body` sets an overflow flag that silently
      cancels the store while the client keeps streaming unaffected. Every
      cache decision fails open: full, oversized, poisoned lock — the request
      proceeds uncached and only the metrics see it.
- [x] **Invalidation (RFC 9111 §4.4).** A non-error (2xx/3xx) response to a
      non-GET/HEAD method through a caching route removes every variant of
      that URI's entry. Write-through correctness for plain CRUD:
      live-verified update-then-read saw the update (`HIT` → POST → `MISS`
      with a fresh origin hit).
- [x] **Observability pays forward.** `ferrum_cache_events_total{result=
      hit|miss|revalidated|stored|evicted|invalidated}` rendered by
      `cache.rs` itself and appended to the observability exposition by the admin
      listener (one scrape, one document); `"cache"` field in the JSON access
      log; `X-Cache: HIT|MISS|REVALIDATED` + `Age` headers.
- [x] **Recorded debt, deliberate:** no stampede defenses (request
      coalescing/singleflight, stale-while-revalidate, TTL jitter — the KB's
      "lovely exercise" is a second synchronization design and its own
      lesson), no disk persistence, no `stale-if-error`, no purge API (the production features part's
      config story owns that).
- [x] **250 unit tests** (230 kept green, +20): key isolation by route/host,
      collision-degrades-to-miss (by construction: full equality), lazy
      expiry, stale-with-validator → restamp revives, Vary variants, LRU
      eviction under tight budgets, oversized-body rejection, invalidation
      across variants, 8-thread hammer staying within bounds, all the
      directive parsing edge cases (case-insensitivity, quoted values), weak
      ETag comparison, 304-head header subset.
- [x] **Live verification, 13 checks all green:** miss→hit with origin
      frozen; TTL expiry; both revalidation legs (`REVALIDATED` + origin 304
      + frozen hit count; client conditional → 304 no body with caching
      headers only); `no-store`/`private` never stored; `Authorization`
      bypass (no X-Cache at all); Vary variants; POST invalidation;
      eviction under `--cache-max-bytes 16k` (30 evictions); metrics
      counters; access-log field; uncached route untouched; keep-alive
      across hits. **One gap found live and fixed:** misses on caching
      routes carried no `X-Cache` header at all, making a caching route's
      miss indistinguishable from an uncached route — `X-Cache: MISS` now
      set on the forwarded path, after the cache snapshot (the stored entry
      must stay free of per-exchange annotations), before the chain/proxy headers
      passes.

## Production features: what was built

Production features: the gap between a program and infrastructure — config
files, graceful shutdown, hot reload. Design at
[`docs/design/production-features.md`](docs/design/production-features.md).

- [x] **The config file is the CLI, persisted — a decision, not a parser
      shortcut.** Ferrum already had a configuration language: eleven parts
      of flags, route specs, and upstream specs, each with a parser and
      startup guardrails. A second schema (nested route tables, a
      `[[middleware]]` array) would mean every value has two parsers that
      must agree forever; config-vs-flag drift is a classic operational bug.
      So `config.rs` parses a stated TOML subset (`key = value`, one
      `[upstreams]` table, one `routes` string array, comments — and loudly
      nothing else) and LOWERS it into the argument vector `main.rs` already
      consumes. File args first, real CLI args after: the parse loop's
      last-write-wins arms implement "CLI overrides file" with zero
      precedence code. Duplicate keys are errors, not last-wins — a config
      where `max-conns` appears twice is drift in progress, and honoring the
      second occurrence silently is how it stays hidden. Every error carries
      a line number.
- [x] **`--validate` (nginx -t).** Parse-and-exit, but through the FULL
      startup path: `parse_settings` runs every guardrail from the proxy headers part's
      protected headers to the security and TLS part's TLS coherence, plus `TlsArgs::build`. Deploy
      pipelines depend on a validator that answers the same question the
      boot would — which is exactly why boot, `--validate`, and SIGHUP
      reload share one extracted function rather than a "reload parser"
      that accepts a subset. Live-verified: a route targeting an undeclared
      upstream fails `--validate` with the same message boot would give.
- [x] **Graceful shutdown — the KB's four-step choreography, on machinery
      already built.** (1) `tokio::signal` streams for SIGTERM/SIGINT,
      `select!`ed with `accept()`. (2) Breaking the loop drops the listener;
      the kernel refuses new connections from that instant. (3) Drain: a
      process-wide `AtomicBool` makes every completing exchange answer
      `Connection: close` (cached responses included) — and the in-flight
      count is **the security and TLS part's `ConnLimiter`**, whose RAII guard releases on every
      exit path; the security accounting IS a drain tracker, no new
      counters, no watch channel. (4) `--drain-timeout` (default 15 s)
      bounds the wait; a second SIGTERM during the drain means "now"; the
      cut count is logged and exit is 0 either way — the deploy succeeded,
      the log records what it cost.
- [x] **Hot reload — the Arc-swap pattern the KB promised in the routing part.** The
      shared handle is `RwLock<Arc<RouteTable>>` (arc-swap without the
      dependency). `handle_client` snapshots the Arc **per exchange**, not
      per connection: a request mid-flight keeps the consistent table it
      started with; the next request on the same keep-alive connection sees
      the new config (per-connection granularity would let one chatty client
      pin a retired config forever). The read lock is held for one refcount
      bump, never across an await — the OS internals part's compiler-enforced rule, still
      compiler-enforced. SIGHUP re-reads the file and runs the ENTIRE
      boot-time parse+build+guardrail path off to the side; only success
      swaps the pointer. An invalid file is rejected wholesale at ERROR and
      the old config stays live — a reload can never take a working proxy
      down. Live-verified: routes swapped under a concurrent 4-second
      request that completed on the old table; a garbage line appended to
      the file logged `reload REJECTED` and traffic continued on the
      current config.
- [x] **The reload's lifetime problem, solved by `Weak`.** Probers used to
      hold `Arc<Upstream>` — immortal-table-era code that becomes a leak
      the moment tables retire: a prober owning a strong ref keeps its pool
      and its idle connections alive forever. Now `spawn_probers` hands each
      task a `Weak<Upstream>`, upgraded per tick and held only for the
      tick; when a reload swaps the table and the last in-flight request
      drops the old Arc, the next upgrade fails and the loop exits. **The
      `Weak` IS the shutdown signal** — no kill channel, no generation
      counter, no task registry. Same fix in `admin.rs`, which had captured
      a boot-time `Vec<Arc<Upstream>>`: `/health` now resolves upstreams
      per request through the shared handle (the old capture would have
      reported — and pinned — the boot config forever).
- [x] **Reload scope, drawn where nginx draws it.** Routes, upstreams, and
      their per-route options reload; listener, TLS material, connection
      limits, cache bounds, and log settings are startup-only (parsed and
      validated on reload, not applied). You can reroute live; you cannot
      re-listen. Metrics label slots stay boot-time — the observability cardinality
      seam is now real: a reload-introduced upstream records under
      `upstream="-"` until restart. Documented, accepted, worth knowing.
- [x] **Explained, deliberately not built** (the course asks for the
      explanation): **graceful restart** — zero-refusal binary upgrade via
      FD passing (nginx: the listening socket survives the exec, so the
      listen queue never closes) or `SO_REUSEPORT` overlap (old and new
      bind simultaneously; brief dual-serving window) — skipped because the
      KB itself concedes the industry answer is increasingly "let the
      orchestrator roll pods", and Ferrum already demonstrates both halves
      (drain + config swap) separately. **Worker processes** — nginx's
      master/worker split exists substantially because C segfaults and a
      worker's death must not take the fleet; Rust panics are per-task and
      Pingora ships single-process multi-threaded on exactly that argument
      (OS internals documented our 8-thread work-stealing runtime).
- [x] **261 unit tests** (250 kept green, +11): the config parser's whole
      grammar (value shapes, comments-vs-# -in-strings, duplicate key/
      upstream rejection, unknown keys/sections, unterminated forms,
      single- and multi-line route arrays, switch-false-is-noop, line
      numbers in errors) and the `Weak` upgrade lifetime contract
      (mid-tick strong ref does not extend the pool; the upgrade after the
      last drop fails).
- [x] **Live verification, all green:** boot from file identical to CLI
      (banner, routing, strip rewrite, admin plane); `--validate` exit 0 /
      exit 1 with the boot-path error; CLI `--admin 9200` overriding the
      file's 9100; SIGHUP route swap under a concurrent slow request that
      finished on the old table; broken-file reload rejected with traffic
      uninterrupted; clean drain — in-flight 4 s request completed, its
      response carried `Connection: close`, then exit with "drained
      cleanly"; deadline drain — a request slower than `--drain-timeout`
      was cut after 3 s with the count logged; new connections refused the
      moment the listener dropped.

## Basic WAF: what was built

Basic WAF: the proxy grows an immune system. Design at
[`docs/design/basic-waf.md`](docs/design/basic-waf.md).
The KB's one-liner was the architecture: "you already built the platform —
the WAF is middleware with opinions."

- [x] **Normalization first — the KB calls it 80% of WAF quality.** Evasion
      is mostly encoding games, so `normalize()` percent-decodes twice (a
      second pass that changes anything IS double-encoding — flagged and
      scored, since legitimate clients single-encode), decodes the entity
      forms attackers use to smuggle angle brackets, lowercases, collapses
      whitespace runs (one `union select` pattern matches all spacings),
      and strips-and-flags null bytes. Broken escapes stay literal — a WAF
      must never 500 on hostile input. `canonicalize_path()` resolves
      `.`/`..` and flags any attempt to climb above root even when the
      final path lands innocently: we cannot know how the BACKEND resolves
      paths, so the *attempt* is the signal (the routing normalization lesson,
      weaponized, per the KB).
- [x] **Score, don't hair-trigger — the ModSecurity CRS model.** ~16 rules
      in a `const` table (data, not code), scanned over four normalized
      surfaces: canonicalized path, query string, User-Agent, Referer.
      Points accumulate; conviction only at the threshold (default 10).
      A lone quote is 2 points — O'Brien buys coffee too; `union`+`select`
      co-occurring is 10, because that conjunction has no benign URL
      reading. Anomaly scoring is the difference between a WAF and a
      false-positive generator ops disables within a week. Benign
      lookalikes are first-class tests: `O'Brien`, `union station`,
      `select a plan`, `script kiddie` as prose, versioned paths — all
      documented as staying under threshold.
- [x] **Detectors:** SQLi (union-select, comment sequences, tautologies —
      including FALSE ones like `or 1=2`, which is how blind injection is
      probed — stacked queries after `;`, timing functions,
      information_schema), XSS (`<script`, event handlers, `javascript:`
      URLs, vector tags, eval-family), traversal (`../` literals scanned
      pre-canonicalization so absorbed climbs still score, sensitive-file
      paths post-canonicalization, encoded and double-encoded forms),
      scanner UAs (sqlmap/nikto/…, conviction-weight; a missing UA is 1
      nuisance point — curl scripts are legitimate, but it tips stacked
      borderline scores, as in CRS).
- [x] **No backreferences, and that's a feature.** The precise tautology
      regex is `(\d+)=\1`; Rust's regex crate rejects backreferences BY
      DESIGN — the same no-backtracking guarantee that OS internals identified as
      the only reason the routing part's `~regex` routes aren't a per-request DoS
      vector. The looser `digit=digit` form convicts blind-injection
      probes correctly anyway. The constraint and its upside are both in
      the rule's comment.
- [x] **Reputation — the health checks breaker pointed inward.** Convictions become
      strikes (16-shard map, the middleware / caching idiom; lazy decay, the caching TTL
      pattern); `ban-after` strikes (default 3) inside the decay window
      bans the IP for `ban-secs` (default 60 s), doubling per repeat ban
      to a 1 h cap — the health checks backoff, applied to clients. A banned IP is
      refused for one hash + one short lock, before any normalization: 
      cheap refusal of known offenders is most of what reputation buys.
      The store is process-wide (one `OnceLock`'d `Arc`): an attacker
      probing /api and /admin is ONE offender — and it survives production features
      reloads, because rerouting is not an amnesty. Memory-only, restart
      amnesties: persistent cross-customer feeds are precisely the
      commercial vendors' moat (KB).
- [x] **A WAF is a middleware — literally.** `impl Middleware for Waf`,
      chain order log → request-id → waf → ratelimit → auth → authz:
      hostility is refused before it consumes a rate token or triggers a
      credential comparison, and the middleware contract supplies rejection
      short-circuiting (a blocked request never touches a backend),
      response-phase unwind (the 403 still carries request-id + log line),
      `rejected_by:"waf"` attribution, and per-route config through the
      existing option partition (`waf=`/`waf-threshold=` joined L6_KEYS —
      they configure a middleware). `waf-threshold` without `waf=` is a
      boot error, the middleware coherence-guardrail pattern.
- [x] **Modes, because every WAF ships watching first.** `;waf=detect`
      logs the verdict, counts `detected`, records strikes (so flipping
      to block starts with history) but never bans and always forwards;
      `;waf=block` convicts. In BOTH modes the rule hit-list goes to the
      error log only — a response that names the rule that fired is a
      payload-tuning oracle, so the client sees a generic 403 and the
      access log carries only the numeric `waf_score`.
- [x] **The honesty checkpoint, kept.** Signature WAFs are a speed bump,
      not a wall; the real injection fixes are parameterized queries and
      output encoding in the application. This part buys the automated
      99%, time during 0-days, and visibility. Request-BODY inspection is
      deliberately absent: Ferrum streams bodies in 16 KB windows (the core networking part's
      flat-memory guarantee) and buffering for inspection is a different
      architecture — the WAF sees heads only and the module docs say so.
- [x] **280 unit tests** (261 kept green, +19): the normalization table,
      canonicalization incl. climbs, every detector against real payloads
      AND benign lookalikes, cross-surface score accumulation, ban
      threshold/lift/backoff-doubling/decay, detect-never-bans, the
      middleware contract (403 with no oracle, benign passes, third
      conviction bans, fourth request refused uninspected).
- [x] **Live verification, all green:** five payload families (incl.
      double-encoded traversal) → 403 with generic body; ban after 3
      convictions refused an INNOCENT request from that IP, lifted after
      the configured 2 s; detect mode forwarded the attack to the backend
      while logging `score=10 rules=[...]`; unprotected route passed the
      same attack untouched; benign lookalikes 200'd; metrics showed
      convicted=3 detected=1 banned=1 ban_refused=3; `waf_score` in the
      JSON log. **Two gaps found live, both fixed + committed:** the WAF
      counters were rendered but never appended to `/metrics` (caught by
      the warning baseline — `render_prometheus` showed up as dead code),
      and the startup banner's middleware summary omitted the WAF layer
      (the banner exists precisely so execution order is readable at
      boot).

## Scalability: what was studied

Scalability & HA — the final part, theory like the OS internals part. Full write-up in
[`docs/scalability.md`](docs/scalability.md). No
production code changed; the work was auditing THIS tree against the
question "what breaks at N > 1?", with every claim verified by grep
rather than recalled.

- [x] **Who balances the load balancers** — the recursion at the top of
      the stack: DNS round-robin (cheap, TTL-slow failover), VRRP floating
      IPs (sub-second, scales to 2), anycast (one IP everywhere via BGP),
      and the L4-tier-over-L7-tier architecture inside every major cloud.
      The satisfying part verified in code: Maglev-style L4 tiers spread
      flows by consistent hashing — the ring `balancer.rs` already builds
      for `chash` — and they hash the 4-tuple for the same reason
      `iphash` exists: affinity to held state.
- [x] **The state audit** (the part's centerpiece): every `static`,
      `OnceLock`, and sharded map in the tree classified per the KB's
      hierarchy. **Don't share:** route table (identical config to all
      instances — the production features part's validate-wholesale/swap-atomic reload IS the data
      plane of an xDS-style control plane), health state (independent
      learning, slight disagreement harmless), pools and metrics
      (per-instance by nature; Prometheus aggregates fleets). **Share
      approximately:** rate limits (×N admission — per-instance ÷N is
      usually fine; Redis for a loose global count), WAF reputation (×N
      strike budgets; commercial cross-customer feeds are the moat), the
      cache (×N misses — wasteful, never incorrect; chash partitioning or
      "the CDN above absorbs it"). **Share for real:** only exactly-once
      duties (cert renewal) via etcd/ZooKeeper leases — use a store,
      implementing Raft is its own course. One pleasant find: The middleware part's
      per-process request-id seeding was cluster-ready three parts
      before clusters existed.
- [x] **HA:** the health checks flap-prevention asymmetry generalizes to fleet
      membership; the observability part's `/health` (with its deliberate degraded-≠-dead
      distinction) is exactly the endpoint an L4 tier would consume; the production features part's
      drain is the per-instance half of a rolling deploy; failure domains
      stack process → machine → site, each layer's failure the next
      layer's health-check event.
- [x] **CDN integration** — three consequences, each landing on a seam
      already built: the "client IP" becomes a CDN node (the proxy headers part's XFF trust
      rules + the security and TLS part's CidrList = the trusted-ranges allowlist), the caching
      cache becomes layer two of two (`s-maxage` is how origins address
      the layers separately), and origin pull is the ideal customer for
      The performance part's pools.
- [x] **The closing map:** every part reappears at cluster scale —
      chash → Maglev, breakers → fleet membership, per-IP buckets →
      replicated approximate limits, SIGHUP → control planes, drain →
      rolling deploys. Distributed systems are the same subject,
      multiplied. Course complete: **14/14 parts, 286 tests, ~11k
      lines, two dependencies** (regex, rustls) — everything else from
      scratch, on purpose.

