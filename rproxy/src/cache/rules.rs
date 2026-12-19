//! HTTP caching rules (RFC 9111) as pure functions over heads. No storage, no locks.

use std::time::Duration;

use super::CachedResponse;
use crate::http::{self, RequestHead, ResponseHead, Version};

/// Storability and lifetime, decided from the response.
pub struct Freshness {
    /// `None` means do not store.
    pub ttl: Option<Duration>,
    /// The response's `Vary` names: lowercased, sorted, deduplicated.
    pub vary_names: Vec<String>,
}

impl Freshness {
    fn not_storable() -> Freshness {
        Freshness {
            ttl: None,
            vary_names: Vec::new(),
        }
    }
}

/// The request `Cache-Control` directives we honor.
pub struct RequestCacheControl {
    /// Do not store this exchange.
    pub no_store: bool,
    /// Do not answer from cache; go to the origin.
    pub no_cache: bool,
}

/// GET only, and never with `Authorization`: a shared cache must not serve one user's
/// authorized response to another.
pub fn request_is_cacheable(req: &RequestHead) -> bool {
    req.method == "GET" && http::header(&req.headers, "authorization").is_none()
}

pub fn request_cache_control(req: &RequestHead) -> RequestCacheControl {
    let value = http::header(&req.headers, "cache-control").unwrap_or("");
    let has = |d: &str| value.split(',').any(|t| t.trim().eq_ignore_ascii_case(d));
    RequestCacheControl {
        no_store: has("no-store"),
        no_cache: has("no-cache"),
    }
}

/// `default_ttl` (the route's `;cache=SECS`) applies only when the response has a
/// validator: freshness we invent must at least be checkable.
pub fn freshness_from_headers(
    status: u16,
    headers: &[(String, String)],
    default_ttl: Duration,
) -> Freshness {
    // 404 too: caching absence shields the backend from retry storms.
    if !matches!(status, 200 | 301 | 404) {
        return Freshness::not_storable();
    }
    // A shared cache must never replay one user's cookie to everyone.
    if http::header(headers, "set-cookie").is_some() {
        return Freshness::not_storable();
    }

    let cc = http::header(headers, "cache-control").unwrap_or("");
    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;
    let mut no_cache = false;
    for tok in cc.split(',') {
        let tok = tok.trim();
        let (name, val) = match tok.split_once('=') {
            Some((n, v)) => (n.trim(), Some(v.trim().trim_matches('"'))),
            None => (tok, None),
        };
        let is = |d: &str| name.eq_ignore_ascii_case(d);
        if is("no-store") || is("private") {
            // `private` forbids exactly our kind of cache: a shared one.
            return Freshness::not_storable();
        } else if is("no-cache") {
            no_cache = true;
        } else if is("max-age") {
            max_age = val.and_then(|v| v.parse().ok());
        } else if is("s-maxage") {
            s_maxage = val.and_then(|v| v.parse().ok());
        }
    }

    let mut vary_names: Vec<String> = Vec::new();
    if let Some(v) = http::header(headers, "vary") {
        for name in v.split(',') {
            let name = name.trim().to_ascii_lowercase();
            // Depends on things we cannot see.
            if name == "*" {
                return Freshness::not_storable();
            }
            if !name.is_empty() && !vary_names.contains(&name) {
                vary_names.push(name);
            }
        }
        vary_names.sort();
    }

    let has_validator =
        http::header(headers, "etag").is_some() || http::header(headers, "last-modified").is_some();

    // `no-cache`: store, but revalidate every use, which needs a validator.
    if no_cache {
        let ttl = has_validator.then_some(Duration::ZERO);
        return Freshness { ttl, vary_names };
    }

    // s-maxage is meant for shared caches, so it wins.
    let ttl = match s_maxage.or(max_age) {
        Some(secs) => Some(Duration::from_secs(secs)),
        None if has_validator => Some(default_ttl),
        None => None,
    };
    Freshness { ttl, vary_names }
}

/// TTL after a 304: its own `Cache-Control` if any, else the route default.
pub fn ttl_from_304(headers: &[(String, String)], default_ttl: Duration) -> Duration {
    freshness_from_headers(200, headers, default_ttl)
        .ttl
        .unwrap_or(default_ttl)
}

/// Weak comparison (RFC 9110 §13.1.2): ignore `W/`, then compare exactly. `*` matches anything.
pub fn etag_matches(if_none_match: &str, entity_etag: &str) -> bool {
    let strip = |s: &str| s.trim().strip_prefix("W/").unwrap_or(s.trim()).to_string();
    let entity = strip(entity_etag);
    if_none_match.split(',').any(|candidate| {
        let c = candidate.trim();
        c == "*" || strip(c) == entity
    })
}

/// `(ETag, Last-Modified)` from response headers.
pub fn validators(headers: &[(String, String)]) -> (Option<String>, Option<String>) {
    (
        http::header(headers, "etag").map(str::to_string),
        http::header(headers, "last-modified").map(str::to_string),
    )
}

/// 304 for a matching client conditional, with the headers that guide caching.
pub fn not_modified_head(cached: &CachedResponse) -> ResponseHead {
    let keep = ["etag", "cache-control", "vary", "last-modified", "expires"];
    let headers = cached
        .headers
        .iter()
        .filter(|(n, _)| keep.contains(&n.to_ascii_lowercase().as_str()))
        .cloned()
        .collect();
    ResponseHead {
        version: Version::Http11,
        status: 304,
        reason: "Not Modified".to_string(),
        headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(headers: Vec<(&str, &str)>) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: "/".into(),
            version: Version::Http11,
            headers: hdrs(&headers),
        }
    }

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn request_gates() {
        assert!(request_is_cacheable(&get(vec![])));
        assert!(!request_is_cacheable(&get(vec![(
            "Authorization",
            "Bearer x"
        )])));
        let mut post = get(vec![]);
        post.method = "POST".into();
        assert!(!request_is_cacheable(&post));
    }

    #[test]
    fn response_status_gate() {
        let d = Duration::from_secs(60);
        let h = hdrs(&[("Cache-Control", "max-age=10")]);
        assert!(freshness_from_headers(200, &h, d).ttl.is_some());
        assert!(freshness_from_headers(301, &h, d).ttl.is_some());
        assert!(freshness_from_headers(404, &h, d).ttl.is_some());
        assert!(freshness_from_headers(500, &h, d).ttl.is_none());
        assert!(freshness_from_headers(302, &h, d).ttl.is_none());
    }

    #[test]
    fn no_store_private_and_set_cookie_block_storage() {
        let d = Duration::from_secs(60);
        for h in [
            hdrs(&[("Cache-Control", "no-store")]),
            hdrs(&[("Cache-Control", "private, max-age=100")]),
            hdrs(&[("Cache-Control", "MAX-AGE=100"), ("Set-Cookie", "sid=1")]),
        ] {
            assert!(freshness_from_headers(200, &h, d).ttl.is_none());
        }
    }

    #[test]
    fn s_maxage_beats_max_age_and_directives_are_case_insensitive() {
        let d = Duration::from_secs(60);
        let h = hdrs(&[("Cache-Control", "max-age=100, S-MaxAge=5")]);
        assert_eq!(
            freshness_from_headers(200, &h, d).ttl,
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn no_cache_means_store_but_always_stale() {
        let d = Duration::from_secs(60);
        let with_validator = hdrs(&[("Cache-Control", "no-cache"), ("ETag", "\"a\"")]);
        assert_eq!(
            freshness_from_headers(200, &with_validator, d).ttl,
            Some(Duration::ZERO)
        );
        let without = hdrs(&[("Cache-Control", "no-cache")]);
        assert!(freshness_from_headers(200, &without, d).ttl.is_none());
    }

    #[test]
    fn default_ttl_only_with_validator() {
        let d = Duration::from_secs(60);
        let with = hdrs(&[("ETag", "\"a\"")]);
        assert_eq!(freshness_from_headers(200, &with, d).ttl, Some(d));
        let without = hdrs(&[("Content-Type", "text/html")]);
        assert!(freshness_from_headers(200, &without, d).ttl.is_none());
    }

    #[test]
    fn vary_star_uncacheable_vary_names_normalized() {
        let d = Duration::from_secs(60);
        let star = hdrs(&[("Cache-Control", "max-age=10"), ("Vary", "*")]);
        assert!(freshness_from_headers(200, &star, d).ttl.is_none());
        let v = hdrs(&[
            ("Cache-Control", "max-age=10"),
            ("Vary", "Accept-Encoding, ACCEPT-language, accept-encoding"),
        ]);
        let f = freshness_from_headers(200, &v, d);
        assert_eq!(f.vary_names, vec!["accept-encoding", "accept-language"]);
    }

    #[test]
    fn etag_comparison_rules() {
        assert!(etag_matches("\"abc\"", "\"abc\""));
        assert!(etag_matches("W/\"abc\"", "\"abc\"")); // weak comparison
        assert!(etag_matches("\"abc\"", "W/\"abc\""));
        assert!(etag_matches("\"x\", \"abc\"", "\"abc\"")); // list
        assert!(etag_matches("*", "\"anything\""));
        assert!(!etag_matches("\"abc\"", "\"abd\""));
    }

    #[test]
    fn request_cache_control_parsing() {
        let cc = request_cache_control(&get(vec![("Cache-Control", "no-store, no-cache")]));
        assert!(cc.no_store && cc.no_cache);
        let cc = request_cache_control(&get(vec![]));
        assert!(!cc.no_store && !cc.no_cache);
    }

    #[test]
    fn not_modified_head_carries_caching_headers_only() {
        let cached = CachedResponse {
            status: 200,
            reason: "OK".into(),
            headers: hdrs(&[
                ("ETag", "\"v\""),
                ("Cache-Control", "max-age=10"),
                ("Content-Type", "text/html"),
                ("Content-Length", "100"),
            ]),
            body: Vec::new().into(),
            age_secs: 0,
            etag: Some("\"v\"".into()),
        };
        let h = not_modified_head(&cached);
        assert_eq!(h.status, 304);
        assert!(http::header(&h.headers, "etag").is_some());
        assert!(http::header(&h.headers, "content-type").is_none());
        assert!(http::header(&h.headers, "content-length").is_none());
    }
}
