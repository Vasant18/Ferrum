//! WAF middleware: normalize the request head, score it against signature rules, and
//! track repeat offenders.
//!
//! Anomaly scoring: each matching rule adds points and only a total at the threshold
//! convicts, so a lone quote (O'Brien) passes. Heads only: bodies stream and are never
//! buffered for inspection. Signatures slow attackers down; the real fixes live in the app.

mod normalize;
mod reputation;

pub use reputation::{
    DEFAULT_BAN_AFTER, DEFAULT_BAN_BASE, Reputation, configure_reputation, shared_reputation,
};

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use regex::Regex;

use crate::http::{self, RequestHead};
use crate::middleware::{Decision, Middleware, Rejection, ReqCtx};
use normalize::{NormFlags, canonicalize_path, normalize};

pub const DEFAULT_THRESHOLD: u32 = 10;

const DOUBLE_ENCODED_POINTS: u32 = 4;
const NULL_BYTE_POINTS: u32 = 6;
const CLIMB_POINTS: u32 = 8;
/// Legitimate tools often omit User-Agent, so this can never convict alone.
const NO_UA_POINTS: u32 = 1;

enum Pat {
    Sub(&'static str),
    /// Every substring present, in any order.
    All(&'static [&'static str]),
    Re(&'static str),
}

struct Rule {
    name: &'static str,
    points: u32,
    pat: Pat,
}

/// Matched against already-normalized, lowercased text. Noise scores low; unambiguous
/// attack grammar scores at or near the threshold.
#[rustfmt::skip]
static RULES: &[Rule] = &[
    // "union" alone is a station; with "select" it has no benign reading.
    Rule { name: "sqli:union-select", points: 10, pat: Pat::All(&["union", "select"]) },
    Rule { name: "sqli:comment-seq", points: 4, pat: Pat::Re(r"(--|#|/\*)\s*$|/\*.*\*/") },
    // The regex crate has no backreferences, so this also matches `1=2`: still a blind-injection probe.
    Rule { name: "sqli:tautology", points: 8, pat: Pat::Re(r"\b(or|and)\s+(\d+\s*=\s*\d+|'[^']*'\s*=\s*'[^']*')") },
    Rule { name: "sqli:stacked-query", points: 10, pat: Pat::Re(r";\s*(drop|insert|update|delete|create|alter)\b") },
    Rule { name: "sqli:sleep-bench", points: 8, pat: Pat::Re(r"\b(sleep|benchmark|pg_sleep|waitfor)\s*\(") },
    Rule { name: "sqli:info-schema", points: 6, pat: Pat::Sub("information_schema") },
    Rule { name: "sqli:quote", points: 2, pat: Pat::Sub("'") },
    Rule { name: "xss:script-tag", points: 10, pat: Pat::Sub("<script") },
    Rule { name: "xss:event-handler", points: 8, pat: Pat::Re(r"\bon(error|load|click|mouseover|focus|submit)\s*=") },
    Rule { name: "xss:js-url", points: 8, pat: Pat::Sub("javascript:") },
    Rule { name: "xss:vector-tag", points: 6, pat: Pat::Re(r"<(img|svg|iframe|object|embed|body)\b") },
    Rule { name: "xss:eval-family", points: 6, pat: Pat::Re(r"\b(eval|settimeout|setinterval|document\.cookie|window\.location)\b") },
    Rule { name: "traversal:dotdot", points: 8, pat: Pat::Sub("../") },
    Rule { name: "traversal:sensitive-file", points: 8, pat: Pat::Re(r"/etc/(passwd|shadow|hosts)|(^|/)proc/self|boot\.ini|win\.ini") },
    Rule { name: "scanner:tool-ua", points: 10, pat: Pat::Re(r"\b(sqlmap|nikto|nessus|acunetix|dirbuster|gobuster|wpscan|masscan|zgrab)\b") },
];

/// The rule regexes, compiled once, indexed like `RULES`.
fn compiled() -> &'static [Option<Regex>] {
    static COMPILED: OnceLock<Vec<Option<Regex>>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .map(|r| match r.pat {
                Pat::Re(src) => Some(Regex::new(src).expect("static rule regex must compile")),
                _ => None,
            })
            .collect()
    })
}

/// Score and matching rule names. The names go to the log only, never the client.
#[derive(Debug, Default)]
pub struct Verdict {
    pub score: u32,
    pub hits: Vec<&'static str>,
}

impl Verdict {
    fn add(&mut self, name: &'static str, points: u32) {
        self.score += points;
        self.hits.push(name);
    }

    fn add_evasion(&mut self, flags: &NormFlags) {
        if flags.double_encoded {
            self.add("evasion:double-encoding", DOUBLE_ENCODED_POINTS);
        }
        if flags.null_byte {
            self.add("evasion:null-byte", NULL_BYTE_POINTS);
        }
    }

    fn scan(&mut self, text: &str) {
        for (rule, re) in RULES.iter().zip(compiled()) {
            let hit = match (&rule.pat, re) {
                (Pat::Sub(s), _) => text.contains(s),
                (Pat::All(subs), _) => subs.iter().all(|s| text.contains(s)),
                (Pat::Re(_), Some(re)) => re.is_match(text),
                (Pat::Re(_), None) => false,
            };
            if hit {
                self.add(rule.name, rule.points);
            }
        }
    }
}

/// Score the path, query, User-Agent and Referer. Other headers were already
/// constrained by the parser.
pub fn inspect(req: &RequestHead) -> Verdict {
    let mut verdict = Verdict::default();

    let (raw_path, raw_query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    let (decoded_path, path_flags) = normalize(raw_path, false);
    let (canon, climbed) = canonicalize_path(&decoded_path);
    verdict.add_evasion(&path_flags);
    if climbed {
        verdict.add("traversal:climb-above-root", CLIMB_POINTS);
    }
    // The decoded form still shows `../`; the canonical form shows files that only appear after resolving.
    verdict.scan(&decoded_path);
    if canon != decoded_path {
        verdict.scan(&canon);
    }

    if let Some(q) = raw_query {
        let (norm_q, q_flags) = normalize(q, true);
        verdict.add_evasion(&q_flags);
        verdict.scan(&norm_q);
    }

    match http::header(&req.headers, "user-agent") {
        Some(ua) => verdict.scan(&normalize(ua, false).0),
        None => verdict.add("scanner:no-ua", NO_UA_POINTS),
    }
    if let Some(referer) = http::header(&req.headers, "referer") {
        verdict.scan(&normalize(referer, false).0);
    }

    verdict
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum WafMode {
    /// Log and count, but forward. Every WAF should run here before it blocks.
    Detect,
    Block,
}

impl WafMode {
    pub fn parse(s: &str) -> Result<WafMode, String> {
        match s {
            "detect" => Ok(WafMode::Detect),
            "block" => Ok(WafMode::Block),
            other => Err(format!("waf mode {other:?} (expected block|detect)")),
        }
    }
}

pub struct Waf {
    pub mode: WafMode,
    pub threshold: u32,
    pub reputation: Arc<Reputation>,
}

/// A plain 403. Naming the rule that fired would help attackers tune payloads.
fn forbidden() -> Rejection {
    Rejection {
        status: 403,
        reason: "Forbidden",
        headers: Vec::new(),
        body: "403 Forbidden\n".to_string(),
    }
}

impl Middleware for Waf {
    fn name(&self) -> &'static str {
        "waf"
    }

    fn on_request(&self, req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision {
        let now = Instant::now();
        // The socket address, never X-Forwarded-For.
        let ip = ctx.peer.ip();
        let stats = &self.reputation.stats;

        // Before inspection, so a banned IP costs one hash and one short lock.
        if self.mode == WafMode::Block && self.reputation.is_banned(ip, now) {
            stats.ban_refused.fetch_add(1, Ordering::Relaxed);
            crate::debug!("[{}] waf: refused banned ip", ctx.peer);
            return Decision::Reject(forbidden());
        }

        let verdict = inspect(req);
        if verdict.score == 0 {
            return Decision::Continue;
        }
        ctx.waf_score = Some(verdict.score);
        if verdict.score < self.threshold {
            return Decision::Continue;
        }

        let is_blocking = self.mode == WafMode::Block;
        let outcome = if is_blocking {
            "BLOCKED"
        } else {
            "detected (not blocked)"
        };
        crate::warn!(
            "[{}] waf: {outcome} {} {} score={} rules={:?}",
            ctx.peer,
            ctx.method,
            ctx.target,
            verdict.score,
            verdict.hits
        );
        // Detect mode still records strikes, so switching to block starts with history.
        let ban = self.reputation.strike(ip, now, is_blocking);
        if !is_blocking {
            stats.detected.fetch_add(1, Ordering::Relaxed);
            return Decision::Continue;
        }
        stats.convicted.fetch_add(1, Ordering::Relaxed);
        if let Some(term) = ban {
            crate::warn!("[{}] waf: banned for {:?}", ctx.peer, term);
        }
        Decision::Reject(forbidden())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Version;
    use std::time::Duration;

    fn get(target: &str, headers: Vec<(&str, &str)>) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: target.into(),
            version: Version::Http11,
            headers: headers
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn score(target: &str) -> u32 {
        inspect(&get(target, vec![("User-Agent", "Mozilla/5.0")])).score
    }

    #[test]
    fn sqli_payloads_convict() {
        assert!(score("/login?user=admin&pass=%27%20OR%201=1--") >= DEFAULT_THRESHOLD);
        assert!(score("/q?id=1%20UNION%20SELECT%20password%20FROM%20users") >= DEFAULT_THRESHOLD);
        assert!(score("/q?id=1;DROP%20TABLE%20users") >= DEFAULT_THRESHOLD);
        assert!(score("/q?id=1%20AND%20sleep(5)--") >= DEFAULT_THRESHOLD);
        assert!(score("/q?t=information_schema.tables%20--") >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn xss_payloads_convict() {
        assert!(score("/s?q=%3Cscript%3Ealert(1)%3C/script%3E") >= DEFAULT_THRESHOLD);
        assert!(score("/s?q=%3Cimg%20src=x%20onerror=alert(1)%3E") >= DEFAULT_THRESHOLD);
        assert!(score("/s?q=javascript:document.cookie") >= DEFAULT_THRESHOLD);
        assert!(score("/s?q=&lt;script&gt;alert(1)&lt;/script&gt;") >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn traversal_payloads_convict() {
        assert!(score("/files/../../../etc/passwd") >= DEFAULT_THRESHOLD);
        assert!(score("/files/%2e%2e/%2e%2e/etc/passwd") >= DEFAULT_THRESHOLD);
        assert!(score("/files/%252e%252e/%252e%252e/etc/shadow") >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn scanner_ua_convicts() {
        let v = inspect(&get("/", vec![("User-Agent", "sqlmap/1.7-dev")]));
        assert!(v.score >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn benign_traffic_passes() {
        assert!(score("/search?q=O%27Brien") < DEFAULT_THRESHOLD);
        assert!(score("/directions?to=union+station") < DEFAULT_THRESHOLD);
        assert!(score("/pricing?cta=select+a+plan") < DEFAULT_THRESHOLD);
        assert!(score("/blog?tag=script+kiddie+culture") < DEFAULT_THRESHOLD);
        assert!(score("/docs/1.2.3/api") < DEFAULT_THRESHOLD);
        assert!(score("/api/users/42?fields=name,email") == 0);
    }

    #[test]
    fn no_ua_is_a_nudge_not_a_conviction() {
        let v = inspect(&get("/plain", vec![]));
        assert_eq!(v.score, NO_UA_POINTS);
        assert!(v.score < DEFAULT_THRESHOLD);
    }

    #[test]
    fn scores_accumulate_across_surfaces() {
        // Quote (2) + comment (4) stays under; a scanner UA (10) on top convicts.
        let weak = inspect(&get("/q?a=%27--", vec![("User-Agent", "Mozilla")]));
        assert!(weak.score < DEFAULT_THRESHOLD);
        let stacked = inspect(&get("/q?a=%27--", vec![("User-Agent", "nikto/2.1")]));
        assert!(stacked.score >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn waf_blocks_convicts_and_passes_benign() {
        let waf = Waf {
            mode: WafMode::Block,
            threshold: DEFAULT_THRESHOLD,
            reputation: Arc::new(Reputation::new(3, Duration::from_secs(60))),
        };
        let mut ctx = ReqCtx::new("127.0.0.1:9".parse().unwrap(), "GET".into(), "/".into());
        let mut attack = get("/q?id=1%20UNION%20SELECT%20*%20FROM%20users--", vec![]);
        match waf.on_request(&mut attack, &mut ctx) {
            Decision::Reject(rej) => {
                assert_eq!(rej.status, 403);
                assert!(!rej.body.contains("union"), "no rule oracle in the body");
            }
            Decision::Continue => panic!("attack must be blocked"),
        }
        let mut benign = get("/api/users/42", vec![("User-Agent", "Mozilla")]);
        assert!(matches!(
            waf.on_request(&mut benign, &mut ctx),
            Decision::Continue
        ));
    }

    #[test]
    fn detect_mode_forwards_the_attack() {
        let waf = Waf {
            mode: WafMode::Detect,
            threshold: DEFAULT_THRESHOLD,
            reputation: Arc::new(Reputation::new(3, Duration::from_secs(60))),
        };
        let mut ctx = ReqCtx::new("127.0.0.1:9".parse().unwrap(), "GET".into(), "/".into());
        let mut attack = get("/q?id=%27%20OR%201=1--", vec![]);
        assert!(matches!(
            waf.on_request(&mut attack, &mut ctx),
            Decision::Continue
        ));
        assert!(ctx.waf_score.unwrap() >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn third_conviction_bans_and_fourth_request_is_refused_uninspected() {
        let waf = Waf {
            mode: WafMode::Block,
            threshold: DEFAULT_THRESHOLD,
            reputation: Arc::new(Reputation::new(3, Duration::from_secs(60))),
        };
        let peer: std::net::SocketAddr = "10.9.9.9:1234".parse().unwrap();
        let mut ctx = ReqCtx::new(peer, "GET".into(), "/".into());
        for _ in 0..3 {
            let mut attack = get("/q?id=1%20UNION%20SELECT%20x--", vec![]);
            assert!(matches!(
                waf.on_request(&mut attack, &mut ctx),
                Decision::Reject(_)
            ));
        }
        let mut innocent = get("/perfectly/fine", vec![("User-Agent", "Mozilla")]);
        assert!(matches!(
            waf.on_request(&mut innocent, &mut ctx),
            Decision::Reject(_)
        ));
        assert_eq!(waf.reputation.stats.ban_refused.load(Ordering::Relaxed), 1);
    }
}
