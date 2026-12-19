//! Routing: pick the most specific route for a request's method, host and path.
//!
//! The table is immutable and shared as `Arc<RouteTable>`, so matching never locks.
//! Precedence comes from a specificity score, not from declaration order.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use regex::Regex;

use crate::balancer::{self, Upstream};
use crate::middleware::{Chain, MiddlewareConfig};
use crate::rewrite::RewriteRules;

/// Default TTL for a bare `;cache`: absorbs bursts without serving day-old data.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Route options owned by the router itself.
const CACHE_KEYS: &[&str] = &["cache"];

pub enum PathMatcher {
    /// `/health` matches only `/health`.
    Exact(String),
    /// `/api/` matches `/api/users`.
    Prefix(String),
    /// `/files/` matches exactly one further segment: `/files/a.pdf`.
    Wildcard(String),
    Regex(Regex),
    Any,
}

impl PathMatcher {
    fn matches(&self, path: &str) -> bool {
        match self {
            PathMatcher::Exact(p) => path == p,
            PathMatcher::Prefix(p) => path.starts_with(p.as_str()),
            PathMatcher::Wildcard(prefix) => path
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/')),
            PathMatcher::Regex(re) => re.is_match(path),
            PathMatcher::Any => true,
        }
    }

    /// Higher is more specific. Prefix length breaks ties: longest prefix wins.
    fn specificity(&self) -> u32 {
        match self {
            PathMatcher::Exact(_) => 4000,
            PathMatcher::Wildcard(p) => 3000 + p.len() as u32,
            PathMatcher::Prefix(p) => 2000 + p.len() as u32,
            PathMatcher::Regex(_) => 1000,
            PathMatcher::Any => 0,
        }
    }

    fn describe(&self) -> String {
        match self {
            PathMatcher::Exact(p) => format!("path={p}"),
            PathMatcher::Prefix(p) => format!("prefix={p}"),
            PathMatcher::Wildcard(p) => format!("wildcard={p}*"),
            PathMatcher::Regex(re) => format!("regex={}", re.as_str()),
            PathMatcher::Any => "any".to_string(),
        }
    }
}

/// Match conditions plus everything applied to a matched request.
pub struct Route {
    /// Lower-case host without port; `None` matches any host.
    pub host: Option<String>,
    pub method: Option<String>,
    pub path: PathMatcher,
    /// Shared with every other route naming the same upstream.
    pub upstream: Arc<Upstream>,
    pub rules: RewriteRules,
    pub chain: Chain,
    /// `Some(ttl)` when `;cache` is set; the TTL applies to responses with a validator but no freshness.
    pub cache_ttl: Option<Duration>,
}

/// Process-wide switches that every route inherits.
#[derive(Clone, Copy)]
pub struct RouteDefaults {
    pub forwarded: bool,
    pub request_id: bool,
    pub access_log: bool,
}

impl Route {
    /// Everything goes to one backend.
    pub fn catch_all(backend: &str, defaults: RouteDefaults) -> Self {
        let rules = RewriteRules {
            forwarded: defaults.forwarded,
            ..Default::default()
        };
        Route {
            host: None,
            method: None,
            path: PathMatcher::Any,
            upstream: Arc::new(Upstream::single(backend)),
            rules,
            chain: default_chain(defaults),
            cache_ttl: None,
        }
    }

    fn matches(&self, method: &str, host: Option<&str>, path: &str) -> bool {
        if let Some(h) = &self.host
            && !host.is_some_and(|req_host| req_host.eq_ignore_ascii_case(h))
        {
            return false;
        }
        if let Some(m) = &self.method
            && !method.eq_ignore_ascii_case(m)
        {
            return false;
        }
        self.path.matches(path)
    }

    /// Path rank dominates; a host or method constraint breaks ties.
    fn specificity(&self) -> u32 {
        let mut s = self.path.specificity();
        if self.host.is_some() {
            s += 500;
        }
        if self.method.is_some() {
            s += 100;
        }
        s
    }
}

/// A route's identity for the cache key: its position, in one particular table.
/// A reload builds a new table, so old entries can never match a reordered route.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RouteId {
    pub table: u64,
    pub index: usize,
}

static NEXT_TABLE: AtomicU64 = AtomicU64::new(0);

pub struct RouteTable {
    routes: Vec<Route>,
    generation: u64,
}

impl RouteTable {
    pub fn new(routes: Vec<Route>) -> Self {
        let generation = NEXT_TABLE.fetch_add(1, Ordering::Relaxed);
        RouteTable { routes, generation }
    }

    #[cfg(test)]
    pub fn find(&self, method: &str, host: Option<&str>, path: &str) -> Option<&Arc<Upstream>> {
        self.find_route(method, host, path)
            .map(|(_, r)| &r.upstream)
    }

    /// The most specific matching route. On equal specificity the later-declared route wins.
    pub fn find_route(
        &self,
        method: &str,
        host: Option<&str>,
        path: &str,
    ) -> Option<(RouteId, &Route)> {
        self.routes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.matches(method, host, path))
            .max_by_key(|(_, r)| r.specificity())
            .map(|(index, r)| {
                (
                    RouteId {
                        table: self.generation,
                        index,
                    },
                    r,
                )
            })
    }

    /// Every distinct pool in the table (by `Arc` identity), for the health probers.
    pub fn upstreams(&self) -> Vec<Arc<Upstream>> {
        let mut out: Vec<Arc<Upstream>> = Vec::new();
        for r in &self.routes {
            if !out.iter().any(|u| Arc::ptr_eq(u, &r.upstream)) {
                out.push(Arc::clone(&r.upstream));
            }
        }
        out
    }

    /// One line per route for the startup banner.
    pub fn describe(&self) -> Vec<String> {
        self.routes
            .iter()
            .map(|r| {
                let host = r.host.as_deref().unwrap_or("*");
                let method = r.method.as_deref().unwrap_or("*");
                format!(
                    "{method} {host} {} -> {} (middleware: {})",
                    r.path.describe(),
                    r.upstream.describe(),
                    r.chain.describe(),
                )
            })
            .collect()
    }
}

/// The match half of a route spec, before its target is bound to a pool.
struct RouteMatchers {
    host: Option<String>,
    method: Option<String>,
    path: PathMatcher,
    target: String,
    /// Everything after the first `;`.
    options: String,
}

/// Parse `[METHOD ][host]path_expr=TARGET[;options]`.
fn parse_matchers(spec: &str) -> io::Result<RouteMatchers> {
    let err = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("{m}: {spec:?}"));

    // Cut the options off first: their values contain '=' (`strip=/api`), which would steal the target.
    let (spec, options) = match spec.split_once(';') {
        Some((base, opts)) => (base, opts.to_string()),
        None => (spec, String::new()),
    };

    let (matchers, target) = spec
        .rsplit_once('=')
        .ok_or_else(|| err("route spec missing '=TARGET'"))?;
    if target.is_empty() {
        return Err(err("empty target"));
    }

    let (method, rest) = match matchers.split_once(' ') {
        Some((m, r)) if !m.is_empty() && m.chars().all(|c| c.is_ascii_alphabetic()) => {
            (Some(m.to_ascii_uppercase()), r)
        }
        _ => (None, matchers),
    };

    // A regex takes the whole rest; no host is allowed with it.
    if let Some(pattern) = rest.strip_prefix('~') {
        let re = Regex::new(pattern).map_err(|e| err(&format!("invalid regex ({e})")))?;
        return Ok(RouteMatchers {
            host: None,
            method,
            path: PathMatcher::Regex(re),
            target: target.to_string(),
            options,
        });
    }

    let slash = rest.find('/').ok_or_else(|| err("path must contain '/'"))?;
    let host = if slash == 0 {
        None
    } else {
        Some(rest[..slash].to_ascii_lowercase())
    };
    let path_expr = &rest[slash..];

    // `/**` becomes Prefix("/"): it matches everything, but ranks above a bare `/`.
    let path = if let Some(prefix) = path_expr.strip_suffix("/**") {
        PathMatcher::Prefix(format!("{prefix}/"))
    } else if path_expr == "/" {
        PathMatcher::Any
    } else if let Some(prefix) = path_expr.strip_suffix("/*") {
        PathMatcher::Wildcard(format!("{prefix}/"))
    } else {
        PathMatcher::Exact(path_expr.to_string())
    };

    Ok(RouteMatchers {
        host,
        method,
        path,
        target: target.to_string(),
        options,
    })
}

/// Parse a route spec and bind its target to a pool.
///
/// `path_expr`: `/exact`, `/prefix/*` (one segment), `/prefix/**` (any suffix),
/// `~^/regex$`, or `/` (everything). The target is a declared `--upstream` name,
/// else a `host:port` wrapped as a one-server pool, else an error.
pub fn resolve_route(
    spec: &str,
    upstreams: &HashMap<String, Arc<Upstream>>,
    defaults: RouteDefaults,
) -> io::Result<Route> {
    let m = parse_matchers(spec)?;
    let opts = partition_options(&m.options)?;

    let rules = RewriteRules::from_options(&opts.rewrite, defaults.forwarded)?;
    let chain =
        MiddlewareConfig::from_options(&opts.middleware, defaults.request_id, defaults.access_log)?
            .build();

    let upstream = if let Some(up) = upstreams.get(&m.target) {
        Arc::clone(up)
    } else if balancer::is_host_port(&m.target) {
        Arc::new(Upstream::single(&m.target))
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unknown upstream {:?} (not a declared --upstream name nor a host:port)",
                m.target
            ),
        ));
    };

    let cache_ttl = parse_cache_option(&opts.cache)?;

    Ok(Route {
        host: m.host,
        method: m.method,
        path: m.path,
        upstream,
        rules,
        chain,
        cache_ttl,
    })
}

/// Access log and request id (each toggleable), no auth or rate limit.
pub fn default_chain(defaults: RouteDefaults) -> Chain {
    MiddlewareConfig::from_options("", defaults.request_id, defaults.access_log)
        .expect("empty middleware options never error")
        .build()
}

/// A route's `;options`, split by the parser that owns each key.
struct RouteOptions {
    rewrite: String,
    middleware: String,
    cache: String,
}

/// Split options by owner, keeping each segment verbatim. A key no one owns is an error here.
fn partition_options(opts: &str) -> io::Result<RouteOptions> {
    let mut rewrite: Vec<&str> = Vec::new();
    let mut middleware: Vec<&str> = Vec::new();
    let mut cache: Vec<&str> = Vec::new();
    for raw in opts.split(';') {
        let seg = raw.trim();
        if seg.is_empty() {
            continue;
        }
        // A segment without '=' goes to its owner, which reports the malformed value.
        let key = seg.split_once('=').map(|(k, _)| k.trim()).unwrap_or(seg);
        if crate::rewrite::REWRITE_KEYS.contains(&key) {
            rewrite.push(seg);
        } else if crate::middleware::MIDDLEWARE_KEYS.contains(&key) {
            middleware.push(seg);
        } else if CACHE_KEYS.contains(&key) {
            cache.push(seg);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown route option {key:?}"),
            ));
        }
    }
    Ok(RouteOptions {
        rewrite: rewrite.join(";"),
        middleware: middleware.join(";"),
        cache: cache.join(";"),
    })
}

/// Empty → no caching; `cache` → the default TTL; `cache=SECS` → that TTL (0 = always revalidate).
fn parse_cache_option(seg: &str) -> io::Result<Option<Duration>> {
    if seg.is_empty() {
        return Ok(None);
    }
    let Some((_, v)) = seg.split_once('=') else {
        return Ok(Some(DEFAULT_CACHE_TTL));
    };
    let secs: u64 = v.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cache= expects seconds, got {v:?}"),
        )
    })?;
    Ok(Some(Duration::from_secs(secs)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: RouteDefaults = RouteDefaults {
        forwarded: true,
        request_id: true,
        access_log: true,
    };

    /// Declares each spec's target as a named pool, so opaque targets like `B_ANY` resolve.
    fn table(specs: &[&str]) -> RouteTable {
        let mut ups: HashMap<String, Arc<Upstream>> = HashMap::new();
        for s in specs {
            if let Some((_, target)) = s.rsplit_once('=') {
                ups.entry(target.to_string())
                    .or_insert_with(|| Arc::new(Upstream::single(target)));
            }
        }
        RouteTable::new(
            specs
                .iter()
                .map(|s| resolve_route(s, &ups, ON).unwrap())
                .collect(),
        )
    }

    /// The name of the pool a request routes to.
    fn route_to<'a>(
        t: &'a RouteTable,
        method: &str,
        host: Option<&str>,
        path: &str,
    ) -> Option<&'a str> {
        t.find(method, host, path).map(|u| u.name())
    }

    #[test]
    fn a_rebuilt_table_gives_new_route_ids() {
        let before = table(&["/a=B_A"]);
        let after = table(&["/a=B_A"]);
        let (id_before, _) = before.find_route("GET", None, "/a").unwrap();
        let (id_after, _) = after.find_route("GET", None, "/a").unwrap();
        assert_eq!(id_before.index, id_after.index);
        assert_ne!(
            id_before, id_after,
            "cache entries must not survive a reload"
        );
    }

    #[test]
    fn exact_beats_prefix_beats_catchall() {
        let t = table(&["/=B_ANY", "/api/**=B_PREFIX", "/api/health=B_EXACT"]);
        assert_eq!(route_to(&t, "GET", None, "/api/health"), Some("B_EXACT"));
        assert_eq!(route_to(&t, "GET", None, "/api/users"), Some("B_PREFIX"));
        assert_eq!(route_to(&t, "GET", None, "/other"), Some("B_ANY"));
    }

    #[test]
    fn longest_prefix_wins() {
        let t = table(&["/api/**=B_SHORT", "/api/v2/**=B_LONG"]);
        assert_eq!(route_to(&t, "GET", None, "/api/v2/users"), Some("B_LONG"));
        assert_eq!(route_to(&t, "GET", None, "/api/v1/users"), Some("B_SHORT"));
    }

    #[test]
    fn host_routing() {
        let t = table(&["api.example.com/=B_API", "/=B_DEFAULT"]);
        assert_eq!(
            route_to(&t, "GET", Some("api.example.com"), "/x"),
            Some("B_API")
        );
        assert_eq!(
            route_to(&t, "GET", Some("API.EXAMPLE.COM"), "/x"),
            Some("B_API")
        );
        assert_eq!(
            route_to(&t, "GET", Some("other.com"), "/x"),
            Some("B_DEFAULT")
        );
        assert_eq!(route_to(&t, "GET", None, "/x"), Some("B_DEFAULT"));
    }

    #[test]
    fn method_routing() {
        let t = table(&["POST /upload=B_UP", "/upload=B_GET"]);
        assert_eq!(route_to(&t, "POST", None, "/upload"), Some("B_UP"));
        assert_eq!(route_to(&t, "GET", None, "/upload"), Some("B_GET"));
    }

    #[test]
    fn wildcard_single_segment() {
        let t = table(&["/files/*=B_FILE"]);
        assert_eq!(
            route_to(&t, "GET", None, "/files/report.pdf"),
            Some("B_FILE")
        );
        assert_eq!(route_to(&t, "GET", None, "/files/2026/report.pdf"), None);
        assert_eq!(route_to(&t, "GET", None, "/files/"), None);
    }

    #[test]
    fn regex_routing() {
        let t = table(&["~^/v[0-9]+/=B_VER", "/=B_DEFAULT"]);
        assert_eq!(route_to(&t, "GET", None, "/v2/users"), Some("B_VER"));
        assert_eq!(route_to(&t, "GET", None, "/vX/users"), Some("B_DEFAULT"));
    }

    #[test]
    fn no_match_returns_none() {
        let t = table(&["/api/health=B"]);
        assert_eq!(route_to(&t, "GET", None, "/nope"), None);
    }

    #[test]
    fn host_scoped_route_more_specific_than_bare() {
        let t = table(&["/api/**=B_BARE", "svc.local/api/**=B_HOST"]);
        assert_eq!(
            route_to(&t, "GET", Some("svc.local"), "/api/x"),
            Some("B_HOST")
        );
        assert_eq!(
            route_to(&t, "GET", Some("elsewhere"), "/api/x"),
            Some("B_BARE")
        );
    }

    #[test]
    fn parse_errors() {
        assert!(parse_matchers("/no-target").is_err()); // missing '='
        assert!(parse_matchers("/x=").is_err()); // empty target
        assert!(parse_matchers("~[invalid=B").is_err()); // bad regex
        assert!(parse_matchers("noslash=B").is_err()); // no path
    }

    #[test]
    fn parse_shapes() {
        assert!(matches!(
            parse_matchers("/=B").unwrap().path,
            PathMatcher::Any
        ));
        assert!(matches!(
            parse_matchers("/a=B").unwrap().path,
            PathMatcher::Exact(_)
        ));
        assert!(matches!(
            parse_matchers("/a/**=B").unwrap().path,
            PathMatcher::Prefix(_)
        ));
        assert!(matches!(
            parse_matchers("/a/*=B").unwrap().path,
            PathMatcher::Wildcard(_)
        ));
        assert!(matches!(
            parse_matchers("~^/x=B").unwrap().path,
            PathMatcher::Regex(_)
        ));
        let r = parse_matchers("POST host.com/a=B").unwrap();
        assert_eq!(r.method.as_deref(), Some("POST"));
        assert_eq!(r.host.as_deref(), Some("host.com"));
    }

    #[test]
    fn route_resolution_rules() {
        let mut ups: HashMap<String, Arc<Upstream>> = HashMap::new();
        ups.insert(
            "api".to_string(),
            Arc::new(Upstream::single("127.0.0.1:9001")),
        );

        let named = resolve_route("/svc/**=api", &ups, ON).unwrap();
        assert!(Arc::ptr_eq(&named.upstream, &ups["api"]));

        let wrapped = resolve_route("/=127.0.0.1:9000", &ups, ON).unwrap();
        assert_eq!(wrapped.upstream.name(), "127.0.0.1:9000");

        assert!(resolve_route("/=not_a_pool", &ups, ON).is_err());
    }

    #[test]
    fn route_without_options_gets_default_rules() {
        let r = resolve_route("/api/**=127.0.0.1:9001", &HashMap::new(), ON).unwrap();
        assert!(r.rules.strip.is_none());
        assert!(r.rules.forwarded);
        assert_eq!(r.upstream.name(), "127.0.0.1:9001");
    }

    #[test]
    fn route_with_options_parses_target_correctly() {
        let r = resolve_route(
            "/api/**=127.0.0.1:9001;strip=/api;host=b.local",
            &HashMap::new(),
            ON,
        )
        .unwrap();
        assert_eq!(
            r.upstream.name(),
            "127.0.0.1:9001",
            "target must not absorb the options"
        );
        assert_eq!(r.rules.strip.as_deref(), Some("/api"));
        assert_eq!(r.rules.host.as_deref(), Some("b.local"));
    }

    #[test]
    fn no_forwarded_propagates_to_routes() {
        let r = resolve_route(
            "/=127.0.0.1:9001",
            &HashMap::new(),
            RouteDefaults {
                forwarded: false,
                ..ON
            },
        )
        .unwrap();
        assert!(!r.rules.forwarded);
    }

    #[test]
    fn route_with_bad_option_errors() {
        assert!(resolve_route("/=127.0.0.1:9001;bogus=1", &HashMap::new(), ON).is_err());
        assert!(
            resolve_route(
                "/=127.0.0.1:9001;set-header=Connection:close",
                &HashMap::new(),
                ON
            )
            .is_err(),
            "protected header must be rejected at startup"
        );
    }

    #[test]
    fn rewrite_and_middleware_options_compose() {
        let r = resolve_route(
            "/api/**=127.0.0.1:9002;strip=/api;auth=basic:u:p;rate=10/s",
            &HashMap::new(),
            ON,
        )
        .unwrap();
        assert!(r.rules.strip.is_some(), "rewrite option parsed");
        let d = r.chain.describe();
        assert!(
            d.contains("auth") && d.contains("ratelimit"),
            "middleware chain built: {d}"
        );
    }

    #[test]
    fn unknown_option_still_errors_after_partition() {
        assert!(resolve_route("/=127.0.0.1:9000;bogus=1", &HashMap::new(), ON).is_err());
    }

    #[test]
    fn no_options_gets_default_chain() {
        let r = resolve_route("/=127.0.0.1:9000", &HashMap::new(), ON).unwrap();
        let d = r.chain.describe();
        assert!(d.contains("log") && d.contains("request-id"));
        assert!(!d.contains("auth"));
    }

    #[test]
    fn no_request_id_flag_omits_it_from_chain() {
        let r = resolve_route(
            "/=127.0.0.1:9000",
            &HashMap::new(),
            RouteDefaults {
                request_id: false,
                ..ON
            },
        )
        .unwrap();
        let d = r.chain.describe();
        assert!(!d.contains("request-id"), "request-id disabled: {d}");
        assert!(d.contains("log"));
    }
}
