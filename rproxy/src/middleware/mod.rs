//! The middleware pipeline: policy (logging, ids, WAF, rate limits, auth) around forwarding.
//!
//! The trait is synchronous and works on heads only: `on_request` runs forward before a
//! backend exists, the body streams untouched, then `on_response` runs in reverse. An
//! onion that returned owned responses would force every body to be buffered.

pub mod auth;
pub mod observe;
pub mod ratelimit;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::http::{RequestHead, ResponseHead};
use auth::{Auth, Authz, Credential};
use observe::{AccessLog, RequestId};
use ratelimit::{Limiter, RateLimit};

/// Route options parsed here; the router sends every other option to `rewrite`.
pub const MIDDLEWARE_KEYS: &[&str] = &[
    "auth",
    "realm",
    "require-user",
    "rate",
    "burst",
    "waf",
    "waf-threshold",
];

/// One layer of the pipeline. Shared read-only by every connection task.
pub trait Middleware: Send + Sync {
    /// Stable name for logs and rejection attribution.
    fn name(&self) -> &'static str;

    /// May rewrite the request or context, or stop the exchange with `Reject`.
    fn on_request(&self, req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision;

    fn on_response(&self, _ctx: &ReqCtx, _resp: &mut ResponseHead) {}
}

pub enum Decision {
    Continue,
    /// Send this response instead of forwarding.
    Reject(Rejection),
}

/// A proxy-generated refusal. Has headers because e.g. a 401 needs `WWW-Authenticate`.
pub struct Rejection {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Per-request state shared by the layers. Holds the original method and target,
/// because the head is rewritten before the response phase.
pub struct ReqCtx {
    pub peer: SocketAddr,
    pub started: Instant,
    pub method: String,
    pub target: String,
    pub request_id: String,
    /// Set by `Auth`, checked by `Authz`.
    pub identity: Option<String>,
    pub backend: Option<String>,
    pub upstream: Option<String>,
    pub rejected_by: Option<&'static str>,
    /// Stage times since `started`; `None` when the request never reached the stage.
    pub t_route: Option<Duration>,
    /// Backend connection in hand (dialed or from the pool).
    pub t_connect: Option<Duration>,
    /// First byte of the backend response head.
    pub t_first_byte: Option<Duration>,
    pub pooled: bool,
    /// "hit", "miss" or "revalidated"; `None` when the route does not cache.
    pub cache: Option<&'static str>,
    /// Logged only, never sent to the client: a score in a header would be an oracle.
    pub waf_score: Option<u32>,
}

impl ReqCtx {
    pub fn new(peer: SocketAddr, method: String, target: String) -> Self {
        ReqCtx {
            peer,
            started: Instant::now(),
            method,
            target,
            request_id: String::new(),
            identity: None,
            backend: None,
            upstream: None,
            rejected_by: None,
            t_route: None,
            t_connect: None,
            t_first_byte: None,
            pooled: false,
            cache: None,
            waf_score: None,
        }
    }
}

/// An ordered stack of middleware, built once per route.
pub struct Chain {
    mws: Vec<Box<dyn Middleware>>,
    /// Startup banner text, e.g. `log, request-id, ratelimit(5/s burst=5)`.
    summary: String,
}

impl Chain {
    #[cfg(test)]
    fn new(mws: Vec<Box<dyn Middleware>>) -> Self {
        let summary = mws.iter().map(|m| m.name()).collect::<Vec<_>>().join(", ");
        Chain { mws, summary }
    }

    /// Run `on_request` forward. On rejection, return the rejecting layer's index and response.
    pub fn run_request(
        &self,
        req: &mut RequestHead,
        ctx: &mut ReqCtx,
    ) -> Result<(), (usize, Rejection)> {
        for (i, mw) in self.mws.iter().enumerate() {
            if let Decision::Reject(r) = mw.on_request(req, ctx) {
                ctx.rejected_by = Some(mw.name());
                return Err((i, r));
            }
        }
        Ok(())
    }

    /// Reverse `on_response` over layers `[0, up_to)`: only those entered before the rejecting one.
    pub fn run_response(&self, ctx: &ReqCtx, resp: &mut ResponseHead, up_to: usize) {
        for mw in self.mws[..up_to].iter().rev() {
            mw.on_response(ctx, resp);
        }
    }

    pub fn run_response_all(&self, ctx: &ReqCtx, resp: &mut ResponseHead) {
        self.run_response(ctx, resp, self.mws.len());
    }

    pub fn describe(&self) -> String {
        self.summary.clone()
    }
}

/// One route's middleware options plus the global on/off flags.
pub struct MiddlewareConfig {
    creds: Vec<Credential>,
    realm: String,
    require_user: Vec<String>,
    /// Tokens per second.
    rate: Option<f64>,
    burst: Option<f64>,
    request_id: bool,
    access_log: bool,
    waf: Option<crate::waf::WafMode>,
    waf_threshold: Option<u32>,
}

impl MiddlewareConfig {
    /// Parse the middleware options of a route. The bools are `!--no-request-id` and `!--no-access-log`.
    pub fn from_options(opts: &str, request_id: bool, access_log: bool) -> io::Result<Self> {
        let err = |m: String| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("middleware option: {m}"),
            )
        };

        let mut cfg = MiddlewareConfig {
            creds: Vec::new(),
            realm: "ferrum".to_string(),
            require_user: Vec::new(),
            rate: None,
            burst: None,
            request_id,
            access_log,
            waf: None,
            waf_threshold: None,
        };

        for raw in opts.split(';') {
            let opt = raw.trim();
            if opt.is_empty() {
                continue;
            }
            let (key, value) = opt
                .split_once('=')
                .ok_or_else(|| err(format!("{opt:?} must be name=value")))?;
            let (key, value) = (key.trim(), value.trim());
            if value.is_empty() {
                return Err(err(format!("{key} needs a non-empty value")));
            }

            match key {
                "auth" => cfg.creds.push(parse_credential(value, &err)?),
                "realm" => cfg.realm = value.to_string(),
                "require-user" => cfg.require_user.push(value.to_string()),
                "rate" => cfg.rate = Some(parse_rate(value, &err)?),
                "burst" => {
                    let b: f64 = value
                        .parse()
                        .map_err(|_| err(format!("burst {value:?} is not a number")))?;
                    if b < 1.0 {
                        return Err(err(format!("burst must be >= 1, got {value:?}")));
                    }
                    cfg.burst = Some(b);
                }
                "waf" => cfg.waf = Some(crate::waf::WafMode::parse(value).map_err(err)?),
                "waf-threshold" => {
                    let t: u32 = value
                        .parse()
                        .map_err(|_| err(format!("waf-threshold {value:?} is not a number")))?;
                    if t == 0 {
                        return Err(err("waf-threshold must be >= 1".to_string()));
                    }
                    cfg.waf_threshold = Some(t);
                }
                other => return Err(err(format!("unknown option {other:?}"))),
            }
        }

        // Option pairs that would silently do nothing (or reject everything) fail at startup.
        if !cfg.require_user.is_empty() && cfg.creds.is_empty() {
            return Err(err(
                "require-user needs an auth= on the same route (nothing else can set the identity it checks)".to_string(),
            ));
        }
        if cfg.burst.is_some() && cfg.rate.is_none() {
            return Err(err("burst= needs a rate= on the same route".to_string()));
        }
        if cfg.waf_threshold.is_some() && cfg.waf.is_none() {
            return Err(err(
                "waf-threshold= needs a waf= on the same route".to_string()
            ));
        }

        Ok(cfg)
    }

    /// Default burst is one second of rate, at least 1.
    fn burst_for(&self, rate: f64) -> f64 {
        self.burst.unwrap_or_else(|| rate.ceil().max(1.0))
    }

    fn waf_threshold(&self) -> u32 {
        self.waf_threshold.unwrap_or(crate::waf::DEFAULT_THRESHOLD)
    }

    /// Fixed order: log, request-id, waf, ratelimit, auth, authz.
    /// WAF and rate limit run before auth, so floods never reach a credential compare.
    pub fn build(&self) -> Chain {
        let mut mws: Vec<Box<dyn Middleware>> = Vec::new();

        if self.access_log {
            mws.push(Box::new(AccessLog {
                plain: observe::plain_mode(),
            }));
        }
        if self.request_id {
            mws.push(Box::new(RequestId::new()));
        }
        if let Some(mode) = self.waf {
            // Process-wide reputation: an attacker probing two routes is one offender.
            mws.push(Box::new(crate::waf::Waf {
                mode,
                threshold: self.waf_threshold(),
                reputation: crate::waf::shared_reputation(),
            }));
        }
        if let Some(rate) = self.rate {
            let limiter = Arc::new(Limiter::new(rate, self.burst_for(rate)));
            mws.push(Box::new(RateLimit::new(limiter)));
        }
        if !self.creds.is_empty() {
            mws.push(Box::new(Auth {
                creds: self.creds.clone(),
                realm: self.realm.clone(),
            }));
        }
        if !self.require_user.is_empty() {
            mws.push(Box::new(Authz {
                allowed: self.require_user.clone(),
            }));
        }

        Chain {
            mws,
            summary: self.describe(),
        }
    }

    /// Banner text in chain order, e.g. `log, request-id, ratelimit(5/s burst=5), auth(1 cred)`.
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.access_log {
            parts.push("log".to_string());
        }
        if self.request_id {
            parts.push("request-id".to_string());
        }
        if let Some(mode) = self.waf {
            parts.push(format!("waf({mode:?} threshold={})", self.waf_threshold()));
        }
        if let Some(rate) = self.rate {
            parts.push(format!(
                "ratelimit({rate}/s burst={})",
                self.burst_for(rate)
            ));
        }
        if !self.creds.is_empty() {
            parts.push(format!("auth({} cred)", self.creds.len()));
        }
        if !self.require_user.is_empty() {
            parts.push(format!("authz({} user)", self.require_user.len()));
        }
        parts.join(", ")
    }
}

/// `basic:USER:PASS` (the password may contain colons) or `bearer:TOKEN`.
fn parse_credential(value: &str, err: &impl Fn(String) -> io::Error) -> io::Result<Credential> {
    let (scheme, rest) = value
        .split_once(':')
        .ok_or_else(|| err(format!("auth {value:?} must be scheme:...")))?;
    match scheme {
        "basic" => {
            let (user, pass) = rest
                .split_once(':')
                .ok_or_else(|| err(format!("auth=basic needs user:pass, got {value:?}")))?;
            if user.is_empty() || pass.is_empty() {
                return Err(err(format!(
                    "auth=basic needs a non-empty user and pass, got {value:?}"
                )));
            }
            Ok(Credential::Basic {
                user: user.to_string(),
                pass: pass.to_string(),
            })
        }
        "bearer" => {
            if rest.is_empty() {
                return Err(err("auth=bearer needs a token".to_string()));
            }
            Ok(Credential::Bearer {
                token: rest.to_string(),
                label: "bearer".to_string(),
            })
        }
        other => Err(err(format!(
            "unknown auth scheme {other:?} (want basic or bearer)"
        ))),
    }
}

/// `N/s` or `N/m` to tokens per second. Zero is rejected: omit the option instead.
fn parse_rate(value: &str, err: &impl Fn(String) -> io::Error) -> io::Result<f64> {
    let (n, unit) = value
        .split_once('/')
        .ok_or_else(|| err(format!("rate {value:?} must be N/s or N/m")))?;
    let n: f64 = n
        .trim()
        .parse()
        .map_err(|_| err(format!("rate {value:?} has a non-numeric count")))?;
    if n <= 0.0 {
        return Err(err(format!("rate must be > 0, got {value:?}")));
    }
    match unit.trim() {
        "s" => Ok(n),
        "m" => Ok(n / 60.0),
        other => Err(err(format!("rate unit {other:?} must be s or m"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Version;
    use std::sync::{Arc, Mutex};

    /// Records each phase it runs in, and optionally rejects.
    struct Probe {
        label: &'static str,
        log: Arc<Mutex<Vec<String>>>,
        reject: bool,
    }

    impl Middleware for Probe {
        fn name(&self) -> &'static str {
            self.label
        }
        fn on_request(&self, _req: &mut RequestHead, _ctx: &mut ReqCtx) -> Decision {
            self.log.lock().unwrap().push(format!("req:{}", self.label));
            if self.reject {
                Decision::Reject(Rejection {
                    status: 418,
                    reason: "teapot",
                    headers: vec![],
                    body: String::new(),
                })
            } else {
                Decision::Continue
            }
        }
        fn on_response(&self, _ctx: &ReqCtx, _resp: &mut ResponseHead) {
            self.log
                .lock()
                .unwrap()
                .push(format!("resp:{}", self.label));
        }
    }

    fn req() -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: "/".into(),
            version: Version::Http11,
            headers: vec![],
        }
    }
    fn resp() -> ResponseHead {
        ResponseHead {
            version: Version::Http11,
            status: 200,
            reason: "OK".into(),
            headers: vec![],
        }
    }
    fn ctx() -> ReqCtx {
        ReqCtx::new("127.0.0.1:1".parse().unwrap(), "GET".into(), "/".into())
    }
    fn probes(log: &Arc<Mutex<Vec<String>>>, rejecter: Option<usize>) -> Chain {
        let labels = ["a", "b", "c"];
        let mws: Vec<Box<dyn Middleware>> = labels
            .iter()
            .enumerate()
            .map(|(i, l)| {
                Box::new(Probe {
                    label: l,
                    log: log.clone(),
                    reject: Some(i) == rejecter,
                }) as Box<dyn Middleware>
            })
            .collect();
        Chain::new(mws)
    }

    #[test]
    fn on_request_runs_forward() {
        let log = Arc::new(Mutex::new(vec![]));
        let chain = probes(&log, None);
        assert!(chain.run_request(&mut req(), &mut ctx()).is_ok());
        assert_eq!(*log.lock().unwrap(), ["req:a", "req:b", "req:c"]);
    }

    #[test]
    fn on_response_runs_reverse() {
        let log = Arc::new(Mutex::new(vec![]));
        let chain = probes(&log, None);
        chain.run_response_all(&ctx(), &mut resp());
        assert_eq!(*log.lock().unwrap(), ["resp:c", "resp:b", "resp:a"]);
    }

    #[test]
    fn reject_short_circuits_inner_layers() {
        let log = Arc::new(Mutex::new(vec![]));
        let chain = probes(&log, Some(1)); // "b" rejects
        let err = chain.run_request(&mut req(), &mut ctx());
        assert!(matches!(err, Err((1, _))));
        assert_eq!(*log.lock().unwrap(), ["req:a", "req:b"]);
    }

    #[test]
    fn reject_unwinds_only_entered_layers() {
        let log = Arc::new(Mutex::new(vec![]));
        let chain = probes(&log, Some(1)); // "b" rejects at index 1
        let _ = chain.run_request(&mut req(), &mut ctx());
        log.lock().unwrap().clear();
        chain.run_response(&ctx(), &mut resp(), 1);
        assert_eq!(*log.lock().unwrap(), ["resp:a"]);
    }

    #[test]
    fn parses_all_l6_options() {
        let c = MiddlewareConfig::from_options(
            "auth=basic:admin:pw;auth=bearer:tok;realm=api;require-user=admin;rate=100/s;burst=200",
            true,
            true,
        )
        .unwrap();
        assert_eq!(c.creds.len(), 2);
        assert_eq!(c.realm, "api");
        assert_eq!(c.require_user, vec!["admin"]);
        assert_eq!(c.rate, Some(100.0));
        assert_eq!(c.burst, Some(200.0));
    }

    #[test]
    fn rate_per_minute() {
        let c = MiddlewareConfig::from_options("rate=60/m", true, true).unwrap();
        assert_eq!(c.rate, Some(1.0)); // 60/min = 1/s
    }

    #[test]
    fn require_user_without_auth_errors() {
        assert!(MiddlewareConfig::from_options("require-user=admin", true, true).is_err());
    }

    #[test]
    fn rate_zero_errors() {
        assert!(MiddlewareConfig::from_options("rate=0/s", true, true).is_err());
    }

    #[test]
    fn burst_zero_errors() {
        assert!(MiddlewareConfig::from_options("rate=10/s;burst=0", true, true).is_err());
    }

    #[test]
    fn malformed_rate_errors() {
        assert!(MiddlewareConfig::from_options("rate=abc", true, true).is_err());
        assert!(MiddlewareConfig::from_options("rate=10/x", true, true).is_err());
    }

    #[test]
    fn unknown_auth_scheme_errors() {
        assert!(MiddlewareConfig::from_options("auth=digest:x:y", true, true).is_err());
    }

    #[test]
    fn basic_without_colon_errors() {
        assert!(MiddlewareConfig::from_options("auth=basic:nocolon", true, true).is_err());
    }

    #[test]
    fn basic_password_may_contain_colon() {
        let c = MiddlewareConfig::from_options("auth=basic:admin:p:ss", true, true).unwrap();
        match &c.creds[0] {
            Credential::Basic { user, pass } => {
                assert_eq!(user, "admin");
                assert_eq!(pass, "p:ss");
            }
            _ => panic!("expected Basic"),
        }
    }

    #[test]
    fn default_burst_is_one_second_of_rate() {
        let c = MiddlewareConfig::from_options("rate=50/s", true, true).unwrap();
        assert_eq!(c.burst, None);
        assert!(c.describe().contains("burst=50"));
    }

    #[test]
    fn disabling_request_id_omits_it_from_chain() {
        let c = MiddlewareConfig::from_options("", false, true).unwrap();
        let d = c.describe();
        assert!(d.contains("log"));
        assert!(!d.contains("request-id"));
    }

    #[test]
    fn default_chain_is_log_and_request_id() {
        let c = MiddlewareConfig::from_options("", true, true).unwrap();
        let d = c.describe();
        assert!(d.contains("log") && d.contains("request-id"));
        assert!(!d.contains("auth") && !d.contains("ratelimit"));
    }
}
