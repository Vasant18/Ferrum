//! The proxy engine: one task per client connection, serving its exchanges in order.
//!
//! One exchange: read and check the request, route it, run the middleware, try the
//! cache, forward to a backend (retrying connects), then relay the response.

use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::balancer::{Lease, Upstream};
use crate::cache::{self, Cache, CachedResponse, Freshness, Key, KeyInput, Lookup};
use crate::conn::{BodyCopy, Conn};
use crate::http::{self, BodyFraming, RequestHead, ResponseHead, Version};
use crate::metrics::{Metrics, UpstreamId};
use crate::middleware::{Rejection, ReqCtx};
use crate::router::{Route, RouteId, RouteTable};
use crate::security::Limits;

/// Slowloris defense: a client trickling header bytes is cut off.
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The kernel default (about two minutes) holds client resources far too long.
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Time for a backend to send its response head. Body streaming is not bounded.
pub const DEFAULT_BACKEND_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Retries after a failed connect or head write. Small: retries add load to a struggling pool.
const MAX_RETRIES: usize = 2;

/// Most body bytes we read and discard for a request we answer without forwarding.
const REJECT_DRAIN_CAP: u64 = 64 * 1024;

/// Per-connection headers. Forwarding them breaks each leg's own connection semantics.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
];

// Set once at shutdown; from then on every response says `Connection: close`.
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

pub fn begin_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::Relaxed);
}

fn draining() -> bool {
    SHUTTING_DOWN.load(Ordering::Relaxed)
}

/// State and settings shared by every connection task.
#[derive(Clone)]
pub struct Shared {
    pub routes: Arc<RwLock<Arc<RouteTable>>>,
    pub metrics: Arc<Metrics>,
    pub cache: Arc<Cache>,
    pub backend_timeout: Duration,
    pub limits: Limits,
}

/// Retrying is safe only for methods whose replay cannot repeat a side effect.
fn is_idempotent(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "TRACE"
    )
}

/// Remove hop-by-hop headers and any header the `Connection` header names.
fn strip_hop_by_hop(headers: &mut Vec<(String, String)>) {
    let named: Vec<String> = http::header(headers, "connection")
        .map(|v| {
            v.split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    headers.retain(|(n, _)| {
        let n = n.to_ascii_lowercase();
        !HOP_BY_HOP.contains(&n.as_str()) && !named.contains(&n)
    });
}

fn connection_header(keep_alive: bool) -> (String, String) {
    let value = if keep_alive { "keep-alive" } else { "close" };
    ("Connection".to_string(), value.to_string())
}

/// Facts from the backend's own response head, read before the client leg rewrites it.
#[derive(Clone, Copy)]
struct BackendReuse {
    framing: BodyFraming,
    sent_close: bool,
    is_http11: bool,
}

impl BackendReuse {
    fn from_response(resp: &ResponseHead, framing: BodyFraming) -> Self {
        let sent_close = http::header(&resp.headers, "connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
        BackendReuse {
            framing,
            sent_close,
            is_http11: resp.version == Version::Http11,
        }
    }

    /// Only reached after a clean exchange. Leftover bytes would corrupt the next checkout.
    fn allows_pooling(self, buffer_empty: bool) -> bool {
        self.framing != BodyFraming::UntilClose
            && !self.sent_close
            && self.is_http11
            && buffer_empty
    }
}

/// The request as the client sent it, before any rewriting.
struct ClientRequest {
    method: String,
    target: String,
    version: Version,
    /// Raw `Host` header, port included.
    host: Option<String>,
    framing: BodyFraming,
    keep_alive: bool,
}

impl ClientRequest {
    fn host_without_port(&self) -> &str {
        self.host
            .as_deref()
            .map(http::host_without_port)
            .unwrap_or("")
    }
}

/// One exchange in progress: who it is for, and the clock and metrics slot it records against.
struct Exchange<'a> {
    peer: SocketAddr,
    /// What the client spoke to us; the backend learns it from `X-Forwarded-Proto`.
    scheme: &'static str,
    shared: &'a Shared,
    started: Instant,
    metrics_id: UpstreamId,
}

impl Exchange<'_> {
    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn record(&self, status: u16) {
        self.shared
            .metrics
            .record_request(self.metrics_id, status, self.elapsed());
    }

    /// Send a proxy error, record it, and close the connection.
    async fn refuse<S>(&self, client: &mut Conn<S>, status: u16, reason: &str) -> io::Result<bool>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        respond_error(client, status, reason).await?;
        self.record(status);
        Ok(false)
    }
}

/// Serve one client connection until it closes. Generic so plain TCP and TLS share one path.
pub async fn handle_client<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
    peer: SocketAddr,
    scheme: &'static str,
    shared: &Shared,
) {
    let mut client = Conn::new(client);
    loop {
        // Per exchange, so the next request on a keep-alive connection sees a reloaded table.
        let table: Arc<RouteTable> = match shared.routes.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        };
        match serve_one(&mut client, &table, peer, scheme, shared).await {
            Ok(true) => continue,
            Ok(false) => return,
            Err(e) => {
                crate::warn!("[{peer}] connection ended: {e}");
                return;
            }
        }
    }
}

/// Serve one exchange. `Ok(true)` keeps the client connection open for another.
async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Conn<S>,
    table: &RouteTable,
    peer: SocketAddr,
    scheme: &'static str,
    shared: &Shared,
) -> io::Result<bool> {
    let Some(head_bytes) = read_request_head(client).await? else {
        return Ok(false);
    };

    // Timed from here: idle keep-alive time before the head belongs to the client.
    let mut x = Exchange {
        peer,
        scheme,
        shared,
        started: Instant::now(),
        metrics_id: shared.metrics.unrouted_id(),
    };

    let (mut req, framing) = match parse_request(client, &head_bytes, &x).await? {
        ControlFlow::Continue(parsed) => parsed,
        ControlFlow::Break(keep_alive) => return Ok(keep_alive),
    };
    let creq = ClientRequest {
        method: req.method.clone(),
        target: req.target.clone(),
        version: req.version,
        host: http::header(&req.headers, "host").map(str::to_string),
        framing,
        keep_alive: http::wants_keep_alive(req.version, &req.headers),
    };

    let host = creq.host.as_deref().map(http::host_without_port);
    let Some((route_id, route)) =
        table.find_route(&creq.method, host, http::target_path(&creq.target))
    else {
        crate::debug!(
            "[{peer}] {} {} {} -> 404 (no route)",
            creq.method,
            creq.target,
            creq.version.as_str()
        );
        return x.refuse(client, 404, "Not Found").await;
    };
    x.metrics_id = shared.metrics.upstream_id(route.upstream.name());

    let mut ctx = ReqCtx::new(peer, creq.method.clone(), creq.target.clone());
    ctx.t_route = Some(x.elapsed());

    // After routing (chains are per route), before any backend work.
    if let Err((entered, rejection)) = route.chain.run_request(&mut req, &mut ctx) {
        return reject(client, &x, route, &ctx, &creq, entered, rejection).await;
    }

    // After the middleware, so a cached answer never bypasses auth or rate limits.
    let plan = match consult_cache(client, &x, route, route_id, &mut req, &mut ctx, &creq).await? {
        ControlFlow::Continue(plan) => plan,
        ControlFlow::Break(keep_alive) => return Ok(keep_alive),
    };

    let head_bytes = prepare_forward_head(&mut req, route, &x, &creq);
    let upstream: &Upstream = &route.upstream;
    let BackendLeg {
        mut lease,
        conn: mut backend,
        pooled,
    } = match connect_backend(client, &x, upstream, &head_bytes, &creq).await? {
        ControlFlow::Continue(leg) => leg,
        ControlFlow::Break(keep_alive) => return Ok(keep_alive),
    };
    ctx.t_connect = Some(x.elapsed());
    ctx.pooled = pooled;
    ctx.upstream = Some(upstream.name().to_string());
    ctx.backend = Some(lease.addr().to_string());
    lease.mark_served();
    // Pessimistic until a response head is in hand: every `?` below then counts as a backend failure.
    lease.mark_failure();

    // From here on nothing is retried: part of the request may already be committed.
    let limits = shared.limits;
    let sent = client
        .copy_body_limited(
            &mut backend.stream_mut(),
            creq.framing,
            Some(limits.max_body),
        )
        .await?;
    if sent == BodyCopy::TooLarge {
        // Only chunked bodies get here; both legs are mid-body and must close.
        crate::debug!(
            "[{peer}] {} {} -> 413 (chunked body exceeded {} bytes mid-stream)",
            creq.method,
            creq.target,
            limits.max_body
        );
        return x.refuse(client, 413, "Payload Too Large").await;
    }
    backend.flush().await?;

    let Some(resp_bytes) = read_backend_head(&mut backend, shared.backend_timeout).await? else {
        lease.mark_failure();
        crate::warn!("[{peer}] backend {} response timed out", lease.addr());
        return x.refuse(client, 504, "Gateway Timeout").await;
    };
    let mut resp = http::parse_response_head(&resp_bytes)?;
    ctx.t_first_byte = Some(x.elapsed());
    let resp_framing = http::response_body_framing(&creq.method, &resp)?;
    let reuse = BackendReuse::from_response(&resp, resp_framing);

    // Passive health check: only 5xx counts against the backend.
    if resp.status >= 500 {
        lease.mark_failure();
    } else {
        lease.mark_success();
    }

    // Only our own conditional request can produce this 304 on a caching route.
    if resp.status == 304
        && let Some(rv) = &plan.revalidate
    {
        let ttl = cache::ttl_from_304(&resp.headers, rv.default_ttl);
        if let Some(cached) = shared.cache.restamp(&rv.key, ttl) {
            ctx.cache = Some("revalidated");
            if reuse.allows_pooling(backend.buffer_is_empty()) {
                lease.return_conn(backend);
            }
            // The request body was already forwarded; nothing is left to drain.
            let keep_alive = serve_cached(
                client,
                &cached,
                rv.client_if_none_match.as_deref(),
                route,
                &ctx,
                creq.keep_alive,
                BodyFraming::None,
            )
            .await?;
            x.record(cached.status);
            return Ok(keep_alive);
        }
        // Evicted since the lookup. Re-asking would replay a committed request, so pass it through.
        crate::warn!("[{peer}] 304 for evicted cache entry; passing through");
    }

    // Hop-by-hop headers first, so the cache stores only the origin's end-to-end headers.
    strip_hop_by_hop(&mut resp.headers);
    let store = plan
        .storable
        .and_then(|s| plan_store(&s, resp.status, &resp.headers));
    if let Some(outcome) = ctx.cache {
        http::set_header(&mut resp.headers, "X-Cache", &outcome.to_ascii_uppercase());
    }
    // Middleware, then the route's explicit rules (operator has the last word), then framing.
    route.chain.run_response_all(&ctx, &mut resp);
    route.rules.apply_response(&mut resp);
    let keep_alive = set_client_framing(&mut resp, resp_framing, creq.keep_alive);

    client.write_all(&http::write_response_head(&resp)).await?;
    relay_body(
        client,
        &mut backend,
        resp_framing,
        store,
        &resp,
        &shared.cache,
    )
    .await?;
    client.flush().await?;

    invalidate_after_write(&shared.cache, route, route_id, &creq, resp.status);

    // Counted only once the client has the whole body.
    x.record(resp.status);

    if reuse.allows_pooling(backend.buffer_is_empty()) {
        lease.return_conn(backend);
    }
    Ok(keep_alive)
}

/// The request head, or `None` when the connection should just close.
async fn read_request_head<S>(client: &mut Conn<S>) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(HEAD_READ_TIMEOUT, client.read_head()).await {
        Err(_) => {
            let _ = respond_error(client, 408, "Request Timeout").await;
            Ok(None)
        }
        Ok(Ok(head)) => Ok(head),
        Ok(Err(e)) => {
            let _ = respond_error(client, 400, "Bad Request").await;
            Err(e)
        }
    }
}

/// Parse the head and apply the checks that need no route: header count and declared body size.
async fn parse_request<S>(
    client: &mut Conn<S>,
    head_bytes: &[u8],
    x: &Exchange<'_>,
) -> io::Result<ControlFlow<bool, (RequestHead, BodyFraming)>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = x.peer;
    let limits = x.shared.limits;
    let req = match http::parse_request_head(head_bytes) {
        Ok(r) => r,
        Err(e) => {
            let _ = respond_error(client, 400, "Bad Request").await;
            x.record(400);
            return Err(e);
        }
    };

    // The head size cap still admits thousands of tiny headers; each one costs a scan per step.
    if req.headers.len() > limits.max_headers {
        crate::debug!(
            "[{peer}] {} {} -> 431 ({} headers, limit {})",
            req.method,
            req.target,
            req.headers.len(),
            limits.max_headers
        );
        return x
            .refuse(client, 431, "Request Header Fields Too Large")
            .await
            .map(ControlFlow::Break);
    }

    let framing = match http::request_body_framing(&req) {
        Ok(f) => f,
        Err(e) => {
            let _ = respond_error(client, 400, "Bad Request").await;
            x.record(400);
            return Err(e);
        }
    };

    // A declared length is refused before reading it; closing makes the unread body harmless.
    if let BodyFraming::Length(n) = framing
        && n > limits.max_body
    {
        crate::debug!(
            "[{peer}] {} {} -> 413 (body {n} bytes, limit {})",
            req.method,
            req.target,
            limits.max_body
        );
        return x
            .refuse(client, 413, "Payload Too Large")
            .await
            .map(ControlFlow::Break);
    }

    Ok(ControlFlow::Continue((req, framing)))
}

/// Answer a middleware rejection. Only the layers entered before the rejecting one see the response.
async fn reject<S>(
    client: &mut Conn<S>,
    x: &Exchange<'_>,
    route: &Route,
    ctx: &ReqCtx,
    creq: &ClientRequest,
    entered: usize,
    rejection: Rejection,
) -> io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let drained = client
        .drain_body(creq.framing, REJECT_DRAIN_CAP)
        .await
        .unwrap_or(false);
    let keep_alive = drained && creq.keep_alive;
    let mut resp = ResponseHead {
        version: Version::Http11,
        status: rejection.status,
        reason: rejection.reason.to_string(),
        headers: rejection.headers,
    };
    route.chain.run_response(ctx, &mut resp, entered);
    send_rejection(client, &resp, &rejection.body, keep_alive).await?;
    x.shared
        .metrics
        .record_rejection(ctx.rejected_by.unwrap_or("other"));
    x.record(rejection.status);
    Ok(keep_alive)
}

/// A response that may be stored once it arrives.
struct Storable {
    key_input: KeyInput,
    default_ttl: Duration,
}

/// A stale entry being revalidated with our own conditional request.
struct Revalidation {
    key: Key,
    default_ttl: Duration,
    /// The client's own `If-None-Match`, replaced on the outbound request by our validator.
    client_if_none_match: Option<String>,
}

/// What the response path needs from the cache lookup. Empty on non-caching routes.
#[derive(Default)]
struct CachePlan {
    storable: Option<Storable>,
    revalidate: Option<Revalidation>,
}

/// Serve a fresh hit, or turn a stale entry into a conditional request.
/// Runs before the rewrite, so the key is built from what the client asked for.
async fn consult_cache<S>(
    client: &mut Conn<S>,
    x: &Exchange<'_>,
    route: &Route,
    route_id: RouteId,
    req: &mut RequestHead,
    ctx: &mut ReqCtx,
    creq: &ClientRequest,
) -> io::Result<ControlFlow<bool, CachePlan>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut plan = CachePlan::default();
    let Some(default_ttl) = route.cache_ttl else {
        return Ok(ControlFlow::Continue(plan));
    };
    let cache_control = cache::request_cache_control(req);
    if !cache::request_is_cacheable(req) || cache_control.no_store {
        return Ok(ControlFlow::Continue(plan));
    }
    let client_if_none_match = http::header(&req.headers, "if-none-match").map(str::to_string);
    let key_input = KeyInput::from_request(route_id, req, creq.host_without_port());

    ctx.cache = Some("miss");
    // Client `no-cache` skips the lookup, but the response may still be stored.
    let lookup = if cache_control.no_cache {
        Lookup::Miss
    } else {
        x.shared.cache.lookup(&key_input)
    };
    match lookup {
        Lookup::Hit(cached) => {
            ctx.cache = Some("hit");
            let keep_alive = serve_cached(
                client,
                &cached,
                client_if_none_match.as_deref(),
                route,
                ctx,
                creq.keep_alive,
                creq.framing,
            )
            .await?;
            x.record(cached.status);
            return Ok(ControlFlow::Break(keep_alive));
        }
        Lookup::Stale {
            key,
            etag,
            last_modified,
        } => {
            if let Some(e) = &etag {
                http::set_header(&mut req.headers, "If-None-Match", e);
            } else if let Some(lm) = &last_modified {
                http::set_header(&mut req.headers, "If-Modified-Since", lm);
            }
            plan.revalidate = Some(Revalidation {
                key,
                default_ttl,
                client_if_none_match,
            });
        }
        Lookup::Miss => {}
    }
    plan.storable = Some(Storable {
        key_input,
        default_ttl,
    });
    Ok(ControlFlow::Continue(plan))
}

/// Rewrite the request and serialize it once. The rewrite appends to `X-Forwarded-For`,
/// so a retry must resend these bytes, never rewrite again.
fn prepare_forward_head(
    req: &mut RequestHead,
    route: &Route,
    x: &Exchange<'_>,
    creq: &ClientRequest,
) -> Vec<u8> {
    let peer = x.peer;
    // Before the rewrite, so a client cannot smuggle in a header that a rule then re-adds.
    strip_hop_by_hop(&mut req.headers);
    let fwd_ctx = crate::rewrite::ForwardContext {
        client_ip: peer.ip(),
        original_host: creq.host.as_deref(),
        // The listener's scheme, never a client-supplied hint.
        scheme: x.scheme,
    };
    route.rules.apply_request(req, &fwd_ctx);
    if req.target != creq.target {
        crate::debug!("[{peer}]   rewrite: {} -> {}", creq.target, req.target);
    }
    if let (Some(before), Some(after)) = (creq.host.as_deref(), http::header(&req.headers, "host"))
        && before != after
    {
        crate::debug!("[{peer}]   host: {before} -> {after}");
    }
    // The proxy owns the framing headers: a second Transfer-Encoding line would be a smuggling desync.
    http::remove_header(&mut req.headers, "transfer-encoding");
    req.version = Version::Http11;
    // Ask for keep-alive so the connection can be pooled; the backend's reply decides.
    req.headers.push(connection_header(true));
    if creq.framing == BodyFraming::Chunked {
        req.headers
            .push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }
    http::write_request_head(req)
}

/// A backend connection with the request head already written.
struct BackendLeg<'u> {
    lease: Lease<'u>,
    conn: Conn<TcpStream>,
    pooled: bool,
}

/// Why one attempt to reach a backend failed. All are safe to retry: no request byte arrived.
enum AttemptFailure {
    Connect(io::Error),
    ConnectTimeout,
    /// A pooled connection the backend closed while it sat idle.
    Write(io::Error),
}

impl AttemptFailure {
    fn status(&self) -> (u16, &'static str) {
        match self {
            AttemptFailure::ConnectTimeout => (504, "Gateway Timeout"),
            AttemptFailure::Connect(_) | AttemptFailure::Write(_) => (502, "Bad Gateway"),
        }
    }

    fn is_connect_error(&self) -> bool {
        !matches!(self, AttemptFailure::Write(_))
    }
}

impl std::fmt::Display for AttemptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttemptFailure::Connect(e) => write!(f, "connect failed: {e}"),
            AttemptFailure::ConnectTimeout => write!(f, "connect timed out"),
            AttemptFailure::Write(e) => write!(f, "write failed: {e}"),
        }
    }
}

async fn dial(addr: &str) -> Result<Conn<TcpStream>, AttemptFailure> {
    match tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(Conn::new(stream))
        }
        Ok(Err(e)) => Err(AttemptFailure::Connect(e)),
        Err(_) => Err(AttemptFailure::ConnectTimeout),
    }
}

async fn send_head(
    mut conn: Conn<TcpStream>,
    head: &[u8],
) -> Result<Conn<TcpStream>, AttemptFailure> {
    match conn.write_all(head).await {
        Ok(()) => Ok(conn),
        Err(e) => Err(AttemptFailure::Write(e)),
    }
}

/// Pick a server, get a connection (pooled first) and send the head, retrying idempotent requests.
async fn connect_backend<'u, S>(
    client: &mut Conn<S>,
    x: &Exchange<'_>,
    upstream: &'u Upstream,
    head: &[u8],
    creq: &ClientRequest,
) -> io::Result<ControlFlow<bool, BackendLeg<'u>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = x.peer;
    let retryable = is_idempotent(&creq.method);
    let mut attempt = 0usize;
    loop {
        let Some(mut lease) = upstream.pick(peer.ip()) else {
            crate::error!(
                "[{peer}] no healthy server in upstream {:?}",
                upstream.name()
            );
            return x
                .refuse(client, 502, "Bad Gateway")
                .await
                .map(ControlFlow::Break);
        };
        let addr = lease.addr().to_string();
        let pooled_conn = lease.take_conn();
        let pooled = pooled_conn.is_some();
        let marker = if pooled {
            " [pooled]".to_string()
        } else if attempt > 0 {
            format!(" [retry {attempt}/{MAX_RETRIES}]")
        } else {
            String::new()
        };
        crate::debug!(
            "[{peer}] {} {} {} -> {}[{}] {addr} (inflight={}){marker}",
            creq.method,
            creq.target,
            creq.version.as_str(),
            upstream.name(),
            upstream.algorithm().tag(),
            lease.inflight(),
        );

        let attempt_result = match pooled_conn {
            Some(conn) => send_head(conn, head).await,
            None => match dial(&addr).await {
                Ok(conn) => send_head(conn, head).await,
                Err(failure) => Err(failure),
            },
        };
        let failure = match attempt_result {
            Ok(conn) => {
                return Ok(ControlFlow::Continue(BackendLeg {
                    lease,
                    conn,
                    pooled,
                }));
            }
            Err(failure) => failure,
        };

        lease.mark_failure();
        if failure.is_connect_error() {
            x.shared.metrics.record_connect_error(x.metrics_id);
        }
        crate::warn!("[{peer}] backend {addr} {failure}");
        drop(lease);
        if retryable && attempt < MAX_RETRIES {
            attempt += 1;
            continue;
        }
        let (status, reason) = failure.status();
        return x
            .refuse(client, status, reason)
            .await
            .map(ControlFlow::Break);
    }
}

/// The backend's response head, or `None` if it timed out.
async fn read_backend_head(
    backend: &mut Conn<TcpStream>,
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    match tokio::time::timeout(timeout, backend.read_head()).await {
        Err(_) => Ok(None),
        Ok(Ok(Some(bytes))) => Ok(Some(bytes)),
        Ok(Ok(None)) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "backend closed before responding",
        )),
        Ok(Err(e)) => Err(e),
    }
}

/// A response the cache will keep, if its body fits.
struct StorePlan {
    key: Key,
    freshness: Freshness,
    /// The origin's end-to-end headers, before client-leg changes.
    headers: Vec<(String, String)>,
}

fn plan_store(s: &Storable, status: u16, headers: &[(String, String)]) -> Option<StorePlan> {
    let freshness = cache::freshness_from_headers(status, headers, s.default_ttl);
    freshness.ttl?;
    Some(StorePlan {
        key: Key::build(&s.key_input, &freshness.vary_names),
        freshness,
        headers: headers.to_vec(),
    })
}

/// Set the client-leg version and framing headers. Returns whether the connection stays open.
fn set_client_framing(
    resp: &mut ResponseHead,
    framing: BodyFraming,
    client_keep_alive: bool,
) -> bool {
    http::remove_header(&mut resp.headers, "transfer-encoding");
    // Our dialect with the client, whatever the backend spoke.
    resp.version = Version::Http11;
    if framing == BodyFraming::UntilClose {
        // Unknown length and we will not buffer: closing marks the end.
        resp.headers.push(connection_header(false));
        return false;
    }
    if framing == BodyFraming::Chunked {
        resp.headers
            .push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }
    let keep_alive = client_keep_alive && !draining();
    resp.headers.push(connection_header(keep_alive));
    keep_alive
}

/// Stream the body to the client, teeing a copy into the cache when planned.
async fn relay_body<S>(
    client: &mut Conn<S>,
    backend: &mut Conn<TcpStream>,
    framing: BodyFraming,
    store: Option<StorePlan>,
    resp: &ResponseHead,
    cache: &Cache,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(plan) = store else {
        backend.copy_body_to(client.stream_mut(), framing).await?;
        return Ok(());
    };
    let mut tee = TeeWriter::new(client.stream_mut(), cache.max_body as usize);
    backend.copy_body_to(&mut tee, framing).await?;
    if tee.overflow {
        return Ok(());
    }
    let (etag, last_modified) = cache::validators(&plan.headers);
    let now = Instant::now();
    cache.store(
        plan.key,
        cache::Entry {
            status: resp.status,
            reason: resp.reason.clone(),
            headers: plan.headers,
            body: tee.buf.into(),
            stored_at: now,
            ttl: plan.freshness.ttl.expect("plan_store requires a ttl"),
            etag,
            last_modified,
            vary_names: plan.freshness.vary_names,
            last_used: now,
        },
    );
    Ok(())
}

/// A successful unsafe method invalidates the cached entry for its URI.
fn invalidate_after_write(
    cache: &Cache,
    route: &Route,
    route_id: RouteId,
    creq: &ClientRequest,
    status: u16,
) {
    let is_unsafe = !matches!(creq.method.as_str(), "GET" | "HEAD");
    if route.cache_ttl.is_some() && is_unsafe && matches!(status, 200..=399) {
        let host = creq.host_without_port().to_ascii_lowercase();
        cache.invalidate(route_id, &host, &creq.target);
    }
}

/// Relays writes to `inner` and keeps a copy up to `cap` bytes. Past the cap it stops copying
/// but keeps relaying: the client is never affected by cache limits.
struct TeeWriter<'a, W> {
    inner: &'a mut W,
    buf: Vec<u8>,
    cap: usize,
    overflow: bool,
}

impl<'a, W: AsyncWrite + Unpin> TeeWriter<'a, W> {
    fn new(inner: &'a mut W, cap: usize) -> Self {
        TeeWriter {
            inner,
            buf: Vec::new(),
            cap,
            overflow: false,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for TeeWriter<'_, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let me = &mut *self;
        // Copy only what the inner writer accepted, so the copy never runs ahead of the wire.
        let poll = std::pin::Pin::new(&mut *me.inner).poll_write(cx, data);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && !me.overflow
        {
            if me.buf.len() + n > me.cap {
                me.overflow = true;
                me.buf = Vec::new();
            } else {
                me.buf.extend_from_slice(&data[..n]);
            }
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Answer from the cache through the same client-leg pipeline as a forwarded response.
/// A matching client `If-None-Match` gets a bodiless 304.
async fn serve_cached<S>(
    client: &mut Conn<S>,
    cached: &CachedResponse,
    client_if_none_match: Option<&str>,
    route: &Route,
    ctx: &ReqCtx,
    client_keep_alive: bool,
    req_framing: BodyFraming,
) -> io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let drained = client
        .drain_body(req_framing, REJECT_DRAIN_CAP)
        .await
        .unwrap_or(false);

    let is_not_modified = matches!((client_if_none_match, &cached.etag),
        (Some(inm), Some(etag)) if cache::etag_matches(inm, etag));

    let mut resp = if is_not_modified {
        cache::not_modified_head(cached)
    } else {
        ResponseHead {
            version: Version::Http11,
            status: cached.status,
            reason: cached.reason.clone(),
            headers: cached.headers.clone(),
        }
    };

    // Before the shared pipeline, so a route rule can still override them.
    http::set_header(&mut resp.headers, "Age", &cached.age_secs.to_string());
    let x_cache = if ctx.cache == Some("revalidated") {
        "REVALIDATED"
    } else {
        "HIT"
    };
    http::set_header(&mut resp.headers, "X-Cache", x_cache);

    route.chain.run_response_all(ctx, &mut resp);
    route.rules.apply_response(&mut resp);

    // The body is in memory, so the length is always known.
    http::remove_header(&mut resp.headers, "transfer-encoding");
    let body: &[u8] = if is_not_modified { &[] } else { &cached.body };
    if !is_not_modified {
        http::set_header(&mut resp.headers, "Content-Length", &body.len().to_string());
    }
    let keep_alive = drained && client_keep_alive && !draining();
    resp.headers.push(connection_header(keep_alive));

    client.write_all(&http::write_response_head(&resp)).await?;
    if !body.is_empty() {
        client.write_all(body).await?;
    }
    client.flush().await?;
    Ok(keep_alive)
}

/// Send a middleware rejection. The proxy replaces any framing headers with its own.
async fn send_rejection<S>(
    client: &mut Conn<S>,
    resp: &ResponseHead,
    body: &str,
    keep_alive: bool,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut headers = resp.headers.clone();
    http::remove_header(&mut headers, "content-length");
    http::remove_header(&mut headers, "transfer-encoding");
    http::remove_header(&mut headers, "connection");
    headers.push(("Content-Type".to_string(), "text/plain".to_string()));
    headers.push(("Content-Length".to_string(), body.len().to_string()));
    headers.push(connection_header(keep_alive));
    let head = ResponseHead {
        version: Version::Http11,
        status: resp.status,
        reason: resp.reason.clone(),
        headers,
    };
    client.write_all(&http::write_response_head(&head)).await?;
    client.write_all(body.as_bytes()).await?;
    client.flush().await
}

/// A minimal proxy-generated error that closes the connection.
async fn respond_error<S>(client: &mut Conn<S>, status: u16, reason: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = format!("{status} {reason}\n");
    let head = ResponseHead {
        version: Version::Http11,
        status,
        reason: reason.to_string(),
        headers: vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Content-Length".to_string(), body.len().to_string()),
            connection_header(false),
        ],
    };
    client.write_all(&http::write_response_head(&head)).await?;
    client.write_all(body.as_bytes()).await?;
    client.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_and_connection_named() {
        let mut headers = vec![
            ("Host".to_string(), "x".to_string()),
            ("Connection".to_string(), "close, X-Custom".to_string()),
            ("Keep-Alive".to_string(), "timeout=5".to_string()),
            ("X-Custom".to_string(), "die".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        strip_hop_by_hop(&mut headers);
        let names: Vec<&str> = headers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["Host", "Accept"]);
    }

    #[test]
    fn idempotent_methods_are_retryable() {
        for m in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
            assert!(is_idempotent(m), "{m} should be retryable");
        }
        for m in ["POST", "PATCH", "CONNECT", "WEIRD"] {
            assert!(!is_idempotent(m), "{m} must NOT be retried");
        }
        assert!(is_idempotent("get"));
    }

    fn reuse(framing: BodyFraming, sent_close: bool, is_http11: bool) -> BackendReuse {
        BackendReuse {
            framing,
            sent_close,
            is_http11,
        }
    }

    #[test]
    fn poolable_when_all_conditions_hold() {
        assert!(reuse(BodyFraming::Length(5), false, true).allows_pooling(true));
    }

    #[test]
    fn not_poolable_on_until_close_framing() {
        assert!(!reuse(BodyFraming::UntilClose, false, true).allows_pooling(true));
    }

    #[test]
    fn not_poolable_when_backend_sent_connection_close() {
        assert!(!reuse(BodyFraming::Length(5), true, true).allows_pooling(true));
    }

    #[test]
    fn not_poolable_on_http10_backend() {
        assert!(!reuse(BodyFraming::Length(5), false, false).allows_pooling(true));
    }

    #[test]
    fn not_poolable_when_buffer_not_empty() {
        assert!(!reuse(BodyFraming::Length(5), false, true).allows_pooling(false));
    }

    #[test]
    fn backend_reuse_reads_connection_close_from_a_list() {
        let resp = ResponseHead {
            version: Version::Http11,
            status: 200,
            reason: "OK".into(),
            headers: vec![("Connection".into(), "upgrade, Close".into())],
        };
        assert!(BackendReuse::from_response(&resp, BodyFraming::Length(1)).sent_close);
    }

    #[test]
    fn client_framing_closes_until_close_bodies() {
        let mut resp = ResponseHead {
            version: Version::Http10,
            status: 200,
            reason: "OK".into(),
            headers: vec![("Transfer-Encoding".into(), "chunked".into())],
        };
        assert!(!set_client_framing(
            &mut resp,
            BodyFraming::UntilClose,
            true
        ));
        assert_eq!(resp.version, Version::Http11);
        assert_eq!(http::header(&resp.headers, "connection"), Some("close"));
        assert_eq!(http::count_header(&resp.headers, "transfer-encoding"), 0);
    }

    #[test]
    fn client_framing_redeclares_chunked_once() {
        let mut resp = ResponseHead {
            version: Version::Http11,
            status: 200,
            reason: "OK".into(),
            headers: vec![("Transfer-Encoding".into(), "chunked".into())],
        };
        assert!(set_client_framing(&mut resp, BodyFraming::Chunked, true));
        assert_eq!(http::count_header(&resp.headers, "transfer-encoding"), 1);
        assert_eq!(
            http::header(&resp.headers, "connection"),
            Some("keep-alive")
        );
    }
}
