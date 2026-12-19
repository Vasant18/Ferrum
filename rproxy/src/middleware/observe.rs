//! Observability middleware: `X-Request-Id` on every request and one access-log line per request.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Decision, Middleware, ReqCtx};
use crate::http::{self, RequestHead, ResponseHead};

// Process-wide (`--log-plain`): mixing JSON and plain lines on one stdout is worse than either.
static PLAIN: AtomicBool = AtomicBool::new(false);

pub fn set_plain(plain: bool) {
    PLAIN.store(plain, Ordering::Relaxed);
}

pub fn plain_mode() -> bool {
    PLAIN.load(Ordering::Relaxed)
}

/// A client-sent id is adopted only if short and log-safe; CR/LF would forge log lines.
pub fn valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Keeps a valid inbound `X-Request-Id` (so traces stitch across hops), else mints one.
pub struct RequestId {
    counter: Arc<AtomicU64>,
    // Per-process prefix so ids from two proxies do not collide in a shared log.
    seed: u64,
}

impl RequestId {
    pub fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        RequestId {
            counter: Arc::new(AtomicU64::new(0)),
            seed,
        }
    }
}

impl Middleware for RequestId {
    fn name(&self) -> &'static str {
        "request-id"
    }

    fn on_request(&self, req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision {
        ctx.request_id = match http::header(&req.headers, "x-request-id") {
            Some(v) if valid_request_id(v) => v.to_string(),
            _ => format!(
                "{:x}-{}",
                self.seed,
                self.counter.fetch_add(1, Ordering::Relaxed)
            ),
        };
        // The backend sees the same id we log.
        http::set_header(&mut req.headers, "X-Request-Id", &ctx.request_id);
        Decision::Continue
    }

    fn on_response(&self, ctx: &ReqCtx, resp: &mut ResponseHead) {
        http::set_header(&mut resp.headers, "X-Request-Id", &ctx.request_id);
    }
}

/// Escape for a JSON string literal (RFC 8259). Stops attacker-controlled values forging fields.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1000.0)
}

/// Milliseconds, or `null` when the stage never ran (0 is a real measurement).
fn opt_ms(d: Option<Duration>) -> String {
    d.map(ms).unwrap_or_else(|| "null".to_string())
}

fn json_str_or_null(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    }
}

/// One access-log line per request. Runs as the outermost layer, so it sees the final status.
pub struct AccessLog {
    pub plain: bool,
}

impl Middleware for AccessLog {
    fn name(&self) -> &'static str {
        "log"
    }

    fn on_request(&self, _req: &mut RequestHead, _ctx: &mut ReqCtx) -> Decision {
        Decision::Continue
    }

    fn on_response(&self, ctx: &ReqCtx, resp: &mut ResponseHead) {
        // One println! per line: stdout is locked per call, so concurrent lines never interleave.
        if self.plain {
            println!("{}", plain_line(ctx, resp));
        } else {
            println!("{}", json_line(ctx, resp));
        }
    }
}

fn plain_line(ctx: &ReqCtx, resp: &ResponseHead) -> String {
    let rejected = ctx
        .rejected_by
        .map(|r| format!(" rejected_by={r}"))
        .unwrap_or_default();
    format!(
        "id={} peer={} method={} target={} status={} dur={}ms upstream={} backend={} user={}{}",
        ctx.request_id,
        ctx.peer,
        ctx.method,
        ctx.target,
        resp.status,
        ms(ctx.started.elapsed()),
        ctx.upstream.as_deref().unwrap_or("-"),
        ctx.backend.as_deref().unwrap_or("-"),
        ctx.identity.as_deref().unwrap_or("-"),
        rejected,
    )
}

/// `ts` is wall-clock for correlation; every duration comes from the monotonic clock.
fn json_line(ctx: &ReqCtx, resp: &ResponseHead) -> String {
    format!(
        "{{\"ts\":\"{ts}\",\"id\":\"{id}\",\"peer\":\"{peer}\",\"method\":\"{method}\",\
         \"target\":\"{target}\",\"status\":{status},\"dur_ms\":{dur_ms},\
         \"route_ms\":{route_ms},\"connect_ms\":{connect_ms},\"ttfb_ms\":{ttfb_ms},\
         \"upstream\":\"{upstream}\",\"backend\":\"{backend}\",\"user\":\"{user}\",\
         \"pooled\":{pooled},\"cache\":{cache},\"waf_score\":{waf},\"rejected_by\":{rejected}}}",
        ts = crate::logging::rfc3339_now(),
        id = json_escape(&ctx.request_id),
        peer = ctx.peer,
        method = json_escape(&ctx.method),
        target = json_escape(&ctx.target),
        status = resp.status,
        dur_ms = ms(ctx.started.elapsed()),
        route_ms = opt_ms(ctx.t_route),
        connect_ms = opt_ms(ctx.t_connect),
        ttfb_ms = opt_ms(ctx.t_first_byte),
        upstream = json_escape(ctx.upstream.as_deref().unwrap_or("-")),
        backend = json_escape(ctx.backend.as_deref().unwrap_or("-")),
        user = json_escape(ctx.identity.as_deref().unwrap_or("-")),
        pooled = ctx.pooled,
        cache = json_str_or_null(ctx.cache),
        waf = ctx.waf_score.map_or("null".to_string(), |s| s.to_string()),
        rejected = json_str_or_null(ctx.rejected_by),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{RequestHead, ResponseHead, Version, header};

    fn req_with(headers: Vec<(String, String)>) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: "/".into(),
            version: Version::Http11,
            headers,
        }
    }
    fn ctx() -> ReqCtx {
        ReqCtx::new("127.0.0.1:1".parse().unwrap(), "GET".into(), "/".into())
    }

    #[test]
    fn generates_id_when_absent() {
        let mw = RequestId::new();
        let mut r = req_with(vec![]);
        let mut c = ctx();
        assert!(matches!(mw.on_request(&mut r, &mut c), Decision::Continue));
        assert!(!c.request_id.is_empty());
        assert_eq!(
            header(&r.headers, "x-request-id"),
            Some(c.request_id.as_str())
        );
    }

    #[test]
    fn honors_valid_inbound_id() {
        let mw = RequestId::new();
        let mut r = req_with(vec![("X-Request-Id".into(), "trace-abc123".into())]);
        let mut c = ctx();
        mw.on_request(&mut r, &mut c);
        assert_eq!(c.request_id, "trace-abc123");
    }

    #[test]
    fn replaces_oversized_inbound_id() {
        let mw = RequestId::new();
        let big = "x".repeat(65);
        let mut r = req_with(vec![("X-Request-Id".into(), big.clone())]);
        let mut c = ctx();
        mw.on_request(&mut r, &mut c);
        assert_ne!(c.request_id, big);
        assert!(!c.request_id.is_empty());
    }

    #[test]
    fn replaces_control_char_inbound_id() {
        let mw = RequestId::new();
        let mut r = req_with(vec![(
            "X-Request-Id".into(),
            "evil\r\nSet-Cookie: x".into(),
        )]);
        let mut c = ctx();
        mw.on_request(&mut r, &mut c);
        assert!(!c.request_id.contains('\r') && !c.request_id.contains('\n'));
    }

    #[test]
    fn echoes_id_onto_response() {
        let mw = RequestId::new();
        let mut c = ctx();
        c.request_id = "abc-1".into();
        let mut resp = ResponseHead {
            version: Version::Http11,
            status: 200,
            reason: "OK".into(),
            headers: vec![],
        };
        mw.on_response(&c, &mut resp);
        assert_eq!(header(&resp.headers, "x-request-id"), Some("abc-1"));
    }

    #[test]
    fn generated_ids_are_unique() {
        let mw = RequestId::new();
        let mut ids = std::collections::HashSet::new();
        for _ in 0..1000 {
            let mut r = req_with(vec![]);
            let mut c = ctx();
            mw.on_request(&mut r, &mut c);
            assert!(ids.insert(c.request_id), "duplicate id generated");
        }
    }

    #[test]
    fn valid_request_id_rules() {
        assert!(valid_request_id("abc-123_XYZ"));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id(&"x".repeat(65)));
        assert!(!valid_request_id("has space"));
        assert!(!valid_request_id("has\nnewline"));
    }

    #[test]
    fn json_escape_hostile_target() {
        assert_eq!(
            json_escape(r#"/x","status":200,"forged":"y"#),
            r#"/x\",\"status\":200,\"forged\":\"y"#
        );
        assert_eq!(json_escape("a\r\nb"), r"a\r\nb");
        assert_eq!(json_escape("tab\there"), r"tab\there");
        assert_eq!(json_escape("\x01"), "\\u0001");
        assert_eq!(json_escape("clean/path?q=1"), "clean/path?q=1");
        assert_eq!(json_escape("héllo/世界"), "héllo/世界");
    }

    #[test]
    fn opt_ms_null_vs_zero() {
        assert_eq!(opt_ms(None), "null");
        assert_eq!(opt_ms(Some(Duration::ZERO)), "0.0");
        assert_eq!(opt_ms(Some(Duration::from_micros(12_340))), "12.3");
    }
}
