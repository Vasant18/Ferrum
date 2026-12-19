//! Ferrum, a reverse proxy in Rust.
//!
//! Usage: `rproxy [LISTEN_ADDR] [FLAGS] ROUTE [ROUTE ...]`
//!
//! A ROUTE is `[METHOD ][host]path_expr=TARGET[;options]` (see `router::resolve_route`):
//!   rproxy 127.0.0.1:8080 /=127.0.0.1:9000
//!   rproxy 127.0.0.1:8080 /api/**=127.0.0.1:9001 /=127.0.0.1:9000
//!   rproxy 127.0.0.1:8080 api.example.com/=10.0.0.5:80 /static/**=10.0.0.6:80
//!
//! `rproxy LISTEN BACKEND` (a bare host:port) is shorthand for `/=BACKEND`.

mod admin;
mod balancer;
mod cache;
mod config;
mod conn;
mod health;
mod http;
mod logging;
mod metrics;
mod middleware;
mod proxy;
mod rewrite;
mod router;
mod security;
mod tls;
mod waf;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio_rustls::TlsAcceptor;

use balancer::Upstream;
use router::{Route, RouteDefaults, RouteTable, resolve_route};

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
const DEFAULT_BACKEND: &str = "127.0.0.1:9000";

#[tokio::main]
async fn main() -> io::Result<()> {
    let launch = split_launch_args(std::env::args().skip(1))?;
    let file_cfg = match &launch.config_path {
        Some(p) => Some(config::load(Path::new(p))?),
        None => None,
    };
    if launch.validate_only {
        validate_and_exit(file_cfg.as_ref(), &launch.cli);
    }

    let (listen_addr, args) = merge_args(file_cfg.as_ref(), launch.cli);
    let (routes, settings) = parse_settings(args)?;

    // Built before binding, so a bad cert or mTLS combination fails with no socket opened.
    let tls_acceptor = settings.tls_args.build()?.map(TlsAcceptor::from);

    // Swapped whole on reload; in-flight requests keep the table they started with.
    let routes = Arc::new(RwLock::new(Arc::new(routes)));
    let cache = Arc::new(cache::Cache::new(
        settings.cache_max_bytes,
        settings.cache_max_entries,
        settings.cache_max_body,
    ));
    // Label slots come from the declared upstreams, never from traffic.
    let upstream_names: Vec<String> = current_table(&routes)
        .upstreams()
        .iter()
        .map(|u| u.name().to_string())
        .collect();
    let metrics = Arc::new(metrics::Metrics::new(&upstream_names));
    let shared = proxy::Shared {
        routes: Arc::clone(&routes),
        metrics,
        cache,
        backend_timeout: settings.backend_timeout,
        limits: settings.limits,
    };

    if settings.max_conns_per_ip > settings.max_conns {
        crate::warn!(
            "--max-conns-per-ip {} exceeds --max-conns {}; the per-IP cap can never be reached",
            settings.max_conns_per_ip,
            settings.max_conns
        );
    }
    let limiter = security::ConnLimiter::new(settings.max_conns, settings.max_conns_per_ip);

    let listener = TcpListener::bind(&listen_addr).await?;
    print_banner(
        &listen_addr,
        &settings,
        tls_acceptor.is_some(),
        &current_table(&routes),
    );

    if let Some(addr) = &settings.admin_addr {
        start_admin(addr, &shared).await?;
    }
    health::spawn_probers(current_table(&routes).upstreams());

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sighup = signal(SignalKind::hangup())?;

    // Keep this loop tiny: anything slow here delays every new client.
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = sighup.recv() => {
                match &launch.config_path {
                    Some(p) => reload(Path::new(p), &routes),
                    None => crate::warn!("SIGHUP ignored: no --config file to reload"),
                }
                continue;
            }
        };
        let (stream, peer) = match accepted {
            Ok(a) => a,
            Err(e) => {
                // Transient (e.g. out of file descriptors): log and keep serving.
                crate::error!("accept error: {e}");
                continue;
            }
        };

        // Cheapest gates first, before any spawn or handshake, on the socket address only.
        let ip = security::normalize_peer(peer);
        if !settings.cidrs.permits(ip) {
            crate::debug!("[{peer}] refused: address not permitted");
            continue;
        }
        let guard = match limiter.try_acquire(ip) {
            Ok(g) => g,
            Err(why) => {
                crate::warn!(
                    "[{peer}] refused: {why} ({} connections in flight)",
                    limiter.in_flight()
                );
                continue;
            }
        };

        // On the raw socket: once TLS wraps it, the proxy no longer sees a TcpStream.
        let _ = stream.set_nodelay(true);
        let acceptor = tls_acceptor.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            // Both guards release on every exit path, including a failed handshake.
            let _guard = guard;
            let _conn_gauge = metrics::ConnGauge::open(&shared.metrics);
            serve_connection(stream, peer, acceptor, &shared).await;
        });
    }

    drain(
        listener,
        &limiter,
        settings.drain_timeout,
        &mut sigterm,
        &mut sigint,
    )
    .await;
    Ok(())
}

/// One accepted connection: TLS handshake if configured, then the HTTP loop.
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: Option<TlsAcceptor>,
    shared: &proxy::Shared,
) {
    let Some(acceptor) = acceptor else {
        proxy::handle_client(stream, peer, "http", shared).await;
        return;
    };
    // Inside the task, never the accept loop: one stalled handshake must not block other clients.
    match tokio::time::timeout(tls::TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => proxy::handle_client(tls, peer, "https", shared).await,
        Ok(Err(e)) => crate::debug!("[{peer}] tls handshake failed: {e}"),
        Err(_) => crate::debug!(
            "[{peer}] tls handshake timed out after {:?}",
            tls::TLS_HANDSHAKE_TIMEOUT
        ),
    }
}

/// Graceful shutdown: stop accepting, answer in-flight requests with `Connection: close`,
/// and wait for them up to `deadline`. A second signal skips the wait.
async fn drain(
    listener: TcpListener,
    limiter: &security::ConnLimiter,
    deadline: Duration,
    sigterm: &mut Signal,
    sigint: &mut Signal,
) {
    drop(listener);
    proxy::begin_shutdown();
    crate::info!(
        "shutdown: draining {} connection(s), deadline {:?}",
        limiter.in_flight(),
        deadline
    );
    let drained = tokio::time::timeout(deadline, async {
        while limiter.in_flight() > 0 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
            }
        }
    })
    .await;
    match (drained, limiter.in_flight()) {
        (Ok(()), 0) => crate::info!("shutdown: drained cleanly"),
        (_, n) => crate::warn!("shutdown: cutting {n} connection(s) still in flight"),
    }
}

/// Bind the admin plane here, so a bad `--admin` address fails startup.
async fn start_admin(addr: &str, shared: &proxy::Shared) -> io::Result<()> {
    let admin_listener = TcpListener::bind(addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("--admin {addr}: {e}")))?;
    println!("  admin: {addr} (/metrics, /health)");
    let metrics = Arc::clone(&shared.metrics);
    let cache = Arc::clone(&shared.cache);
    let routes = Arc::clone(&shared.routes);
    tokio::spawn(admin::serve(admin_listener, metrics, cache, routes));
    Ok(())
}

fn print_banner(listen_addr: &str, s: &Settings, is_tls: bool, table: &RouteTable) {
    let scheme = if is_tls { "https" } else { "http" };
    println!("ferrum: listening on {listen_addr} ({scheme})");
    if is_tls {
        println!(
            "  tls: TLS1.3+1.2, client-auth={:?}",
            s.tls_args.client_auth
        );
    }
    println!(
        "  limits: max-conns={} per-ip={} max-body={} max-headers={}",
        s.max_conns, s.max_conns_per_ip, s.limits.max_body, s.limits.max_headers
    );
    // Only when a policy exists: an always-present "none" line trains people to skip it.
    if !s.cidrs.is_empty() {
        println!("  access: {}", s.cidrs.describe());
    }
    for line in table.describe() {
        println!("  route: {line}");
    }
}

fn current_table(routes: &RwLock<Arc<RouteTable>>) -> Arc<RouteTable> {
    match routes.read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    }
}

/// SIGHUP: rebuild routes and upstreams through the full startup path, then swap.
/// Any error keeps the old table. Listener, TLS, limits and cache bounds need a restart,
/// and upstreams added by a reload record metrics under `upstream="-"`.
fn reload(path: &Path, routes: &RwLock<Arc<RouteTable>>) {
    let started = Instant::now();
    let table = match config::load(path).and_then(|cfg| parse_settings(cfg.args)) {
        Ok((routes, _settings)) => Arc::new(routes),
        Err(e) => {
            crate::error!("reload REJECTED (old config stays live): {e}");
            return;
        }
    };
    // Old probers hold `Weak` refs and stop once the old table is dropped.
    health::spawn_probers(table.upstreams());
    let mut guard = match routes.write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Arc::clone(&table);
    drop(guard);
    let lines = table.describe();
    crate::info!(
        "reload: config applied in {:?} ({} route(s))",
        started.elapsed(),
        lines.len()
    );
    for line in lines {
        crate::info!("  route: {line}");
    }
}

/// `--config` and `--validate`, split from the rest of the command line.
struct LaunchArgs {
    config_path: Option<String>,
    validate_only: bool,
    cli: Vec<String>,
}

fn split_launch_args(args: impl Iterator<Item = String>) -> io::Result<LaunchArgs> {
    let mut launch = LaunchArgs {
        config_path: None,
        validate_only: false,
        cli: Vec::new(),
    };
    let mut args = args;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => launch.config_path = Some(next_val(&mut args, "--config")?),
            "--validate" => launch.validate_only = true,
            _ => launch.cli.push(a),
        }
    }
    Ok(launch)
}

/// `--validate`: run the whole parse and build without binding anything, then exit.
fn validate_and_exit(file_cfg: Option<&config::FileConfig>, cli: &[String]) -> ! {
    let Some(cfg) = file_cfg else {
        eprintln!("--validate requires --config PATH");
        std::process::exit(1);
    };
    let args = cfg.args.iter().chain(cli).cloned();
    let result = parse_settings(args).and_then(|(_, s)| s.tls_args.build().map(|_| ()));
    if let Err(e) = result {
        eprintln!("config INVALID: {e}");
        std::process::exit(1);
    }
    println!("config OK");
    std::process::exit(0);
}

/// File args first, CLI args after, so the CLI wins. Returns the listen address and the rest.
fn merge_args(file_cfg: Option<&config::FileConfig>, cli: Vec<String>) -> (String, Vec<String>) {
    let mut cli = cli.into_iter().peekable();
    let cli_listen = cli.next_if(|a| !a.starts_with("--"));
    let listen_addr = cli_listen
        .or_else(|| file_cfg.and_then(|c| c.listen.clone()))
        .unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    let mut args: Vec<String> = file_cfg.map(|c| c.args.clone()).unwrap_or_default();
    args.extend(cli);
    (listen_addr, args)
}

/// Everything the arguments configure besides routes.
struct Settings {
    admin_addr: Option<String>,
    drain_timeout: Duration,
    cache_max_bytes: u64,
    cache_max_entries: usize,
    cache_max_body: u64,
    backend_timeout: Duration,
    tls_args: tls::TlsArgs,
    max_conns: usize,
    max_conns_per_ip: usize,
    cidrs: security::CidrList,
    limits: security::Limits,
}

/// Boot, `--validate` and reload all parse through here, so they can never disagree.
fn parse_settings(args: impl IntoIterator<Item = String>) -> io::Result<(RouteTable, Settings)> {
    let mut args = args.into_iter();
    let mut upstream_specs: Vec<String> = Vec::new();
    // Anything that is not a flag is a route spec; names resolve after all upstreams are known.
    let mut route_specs: Vec<String> = Vec::new();
    let mut hc = balancer::HealthConfig::default();
    let mut pool_cfg = balancer::PoolConfig::default();
    let mut defaults = RouteDefaults {
        forwarded: true,
        request_id: true,
        access_log: true,
    };
    let mut waf_ban_after = waf::DEFAULT_BAN_AFTER;
    let mut waf_ban_secs = waf::DEFAULT_BAN_BASE;
    let mut s = Settings {
        admin_addr: None,
        drain_timeout: Duration::from_secs(15),
        cache_max_bytes: cache::DEFAULT_MAX_BYTES,
        cache_max_entries: cache::DEFAULT_MAX_ENTRIES,
        cache_max_body: cache::DEFAULT_MAX_BODY,
        backend_timeout: proxy::DEFAULT_BACKEND_RESPONSE_TIMEOUT,
        tls_args: tls::TlsArgs::default(),
        max_conns: security::DEFAULT_MAX_CONNS,
        max_conns_per_ip: security::DEFAULT_MAX_CONNS_PER_IP,
        cidrs: security::CidrList::default(),
        limits: security::Limits::default(),
    };

    while let Some(arg) = args.next() {
        let a = &mut args;
        let flag = arg.as_str();
        match flag {
            "--upstream" => upstream_specs.push(next_val(a, flag)?),
            "--hc-interval" => hc.interval = next_duration(a, flag)?,
            "--hc-timeout" => hc.timeout = next_duration(a, flag)?,
            "--hc-backoff-base" => hc.backoff_base = next_duration(a, flag)?,
            "--hc-backoff-max" => hc.backoff_max = next_duration(a, flag)?,
            "--hc-fail" => hc.fail_threshold = next_number(a, flag)?,
            "--hc-success" => hc.success_threshold = next_number(a, flag)?,
            "--pool-max-idle" => pool_cfg.max_idle = next_number(a, flag)?,
            "--pool-idle-timeout" => pool_cfg.idle_timeout = next_duration(a, flag)?,
            "--backend-timeout" => s.backend_timeout = next_duration(a, flag)?,
            "--tls-cert" => s.tls_args.cert = Some(next_val(a, flag)?.into()),
            "--tls-key" => s.tls_args.key = Some(next_val(a, flag)?.into()),
            "--tls-client-ca" => s.tls_args.client_ca = Some(next_val(a, flag)?.into()),
            "--tls-client-auth" => {
                s.tls_args.client_auth = tls::ClientAuth::parse(&next_val(a, flag)?)?
            }
            "--max-conns" => s.max_conns = next_number(a, flag)?,
            "--max-conns-per-ip" => s.max_conns_per_ip = next_number(a, flag)?,
            "--max-body" => s.limits.max_body = next_size(a, flag)?,
            "--max-headers" => s.limits.max_headers = next_number(a, flag)?,
            // Repeatable, and each value may also be a comma-separated list.
            "--allow-cidr" => {
                for part in next_val(a, flag)?.split(',') {
                    s.cidrs
                        .push_allow(security::Cidr::parse(part).map_err(|e| bad_arg(&e))?);
                }
            }
            "--deny-cidr" => {
                for part in next_val(a, flag)?.split(',') {
                    s.cidrs
                        .push_deny(security::Cidr::parse(part).map_err(|e| bad_arg(&e))?);
                }
            }
            "--no-forwarded" => defaults.forwarded = false,
            "--no-request-id" => defaults.request_id = false,
            "--no-access-log" => defaults.access_log = false,
            "--log-level" => {
                let level = logging::Level::parse(&next_val(a, flag)?).map_err(|e| bad_arg(&e))?;
                logging::set_level(level);
            }
            "--log-plain" => middleware::observe::set_plain(true),
            "--admin" => s.admin_addr = Some(next_val(a, flag)?),
            "--drain-timeout" => s.drain_timeout = next_duration(a, flag)?,
            "--waf-ban-after" => waf_ban_after = next_number(a, flag)?,
            "--waf-ban-secs" => waf_ban_secs = next_duration(a, flag)?,
            "--cache-max-bytes" => s.cache_max_bytes = next_size(a, flag)?,
            "--cache-max-entries" => s.cache_max_entries = next_number(a, flag)?,
            "--cache-max-body" => s.cache_max_body = next_size(a, flag)?,
            _ => route_specs.push(arg),
        }
    }

    // Before any chain is built. First call wins, so strikes survive a reload.
    waf::configure_reputation(waf_ban_after, waf_ban_secs);
    let routes = build_routes(&upstream_specs, &route_specs, &hc, pool_cfg, defaults)?;
    Ok((routes, s))
}

fn bad_arg(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// The value after a flag. A missing value is an error naming the flag.
fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> io::Result<String> {
    args.next()
        .ok_or_else(|| bad_arg(&format!("{flag} requires a value")))
}

fn next_number<T: std::str::FromStr>(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> io::Result<T> {
    next_val(args, flag)?
        .parse()
        .map_err(|_| bad_arg(&format!("{flag} expects a number")))
}

fn next_duration(args: &mut impl Iterator<Item = String>, flag: &str) -> io::Result<Duration> {
    parse_duration(&next_val(args, flag)?)
}

fn next_size(args: &mut impl Iterator<Item = String>, flag: &str) -> io::Result<u64> {
    security::parse_size(&next_val(args, flag)?).map_err(|e| bad_arg(&e))
}

/// `2s`, `500ms`, or a bare number of seconds.
fn parse_duration(s: &str) -> io::Result<Duration> {
    let bad = || bad_arg(&format!("bad duration {s:?} (expected e.g. 2s or 500ms)"));
    // "ms" before "s": "500ms" also ends in 's'.
    if let Some(ms) = s.strip_suffix("ms") {
        return Ok(Duration::from_millis(ms.parse().map_err(|_| bad())?));
    }
    let secs = s.strip_suffix('s').unwrap_or(s);
    Ok(Duration::from_secs(secs.parse().map_err(|_| bad())?))
}

/// Declare the named pools, then resolve every route spec against them.
/// No route specs, or one bare `host:port`, means a single catch-all route.
fn build_routes(
    upstream_specs: &[String],
    route_specs: &[String],
    hc: &balancer::HealthConfig,
    pool_cfg: balancer::PoolConfig,
    defaults: RouteDefaults,
) -> io::Result<RouteTable> {
    let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);

    let mut upstreams: HashMap<String, Arc<Upstream>> = HashMap::new();
    for decl in upstream_specs {
        let (name, spec) = decl
            .split_once('=')
            .ok_or_else(|| bad(format!("--upstream must be NAME=SPEC, got {decl:?}")))?;
        if name.is_empty() {
            return Err(bad(format!("--upstream has empty name: {decl:?}")));
        }
        if upstreams.contains_key(name) {
            return Err(bad(format!("duplicate upstream name {name:?}")));
        }
        upstreams.insert(
            name.to_string(),
            Arc::new(Upstream::from_spec_with_health(name, spec, hc, pool_cfg)?),
        );
    }

    match route_specs {
        [] => {
            return Ok(RouteTable::new(vec![Route::catch_all(
                DEFAULT_BACKEND,
                defaults,
            )]));
        }
        [backend] if !backend.contains('=') => {
            return Ok(RouteTable::new(vec![Route::catch_all(backend, defaults)]));
        }
        _ => {}
    }
    let routes = route_specs
        .iter()
        .map(|spec| resolve_route(spec, &upstreams, defaults))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(RouteTable::new(routes))
}
