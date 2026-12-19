//! Forwarded headers and request/response rewriting.
//!
//! Pure transforms over head structs, with no I/O. Every configured value is
//! validated at parse time, so nothing unsafe can reach the wire later.

use std::io;
use std::net::IpAddr;

use crate::http::{self, RequestHead, ResponseHead};

/// Per-connection facts a request head does not carry.
pub struct ForwardContext<'a> {
    /// Observed on the socket, so it is the one forwarded value that cannot be forged.
    pub client_ip: IpAddr,
    /// The client's `Host`, captured before any rewrite.
    pub original_host: Option<&'a str>,
    /// The client leg's scheme, sent as `X-Forwarded-Proto`.
    pub scheme: &'static str,
}

/// One route's rewrite rules. The default injects the forwarded headers and nothing else.
#[derive(Clone, Debug)]
pub struct RewriteRules {
    /// Path prefix to remove (`strip=/api`).
    pub strip: Option<String>,
    /// Path prefix to add (`prefix=/v2`), after `strip`.
    pub prefix: Option<String>,
    /// Replacement `Host` value (`host=backend.local`).
    pub host: Option<String>,
    pub set_headers: Vec<(String, String)>,
    pub remove_headers: Vec<String>,
    pub set_resp_headers: Vec<(String, String)>,
    pub remove_resp_headers: Vec<String>,
    /// Inject forwarded headers. `--no-forwarded` clears it.
    pub forwarded: bool,
}

// Hand-written: a derived Default would turn forwarded headers off.
impl Default for RewriteRules {
    fn default() -> RewriteRules {
        RewriteRules {
            strip: None,
            prefix: None,
            host: None,
            set_headers: Vec::new(),
            remove_headers: Vec::new(),
            set_resp_headers: Vec::new(),
            remove_resp_headers: Vec::new(),
            forwarded: true,
        }
    }
}

/// Headers no rule may touch: framing and hop-by-hop headers the proxy owns, and `Host`
/// (use `host=`, which keeps `X-Forwarded-Host` correct).
const PROTECTED_HEADERS: [&str; 7] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "host",
    "upgrade",
    "te",
    "trailer",
];

/// Route options parsed here; the router sends every other option to the middleware.
pub const REWRITE_KEYS: &[&str] = &[
    "strip",
    "prefix",
    "host",
    "set-header",
    "remove-header",
    "set-resp-header",
    "remove-resp-header",
];

fn check_not_protected(name: &str, err: &impl Fn(&str) -> io::Error) -> io::Result<()> {
    if PROTECTED_HEADERS
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
    {
        return Err(err(&format!(
            "header {name:?} is managed by the proxy and cannot be rewritten"
        )));
    }
    Ok(())
}

/// A header name must be an RFC 9110 token, the same bar the request parser applies.
fn check_header_name(name: &str, err: &impl Fn(&str) -> io::Error) -> io::Result<()> {
    let is_tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if !name.bytes().all(is_tchar) {
        return Err(err(&format!(
            "header name {name:?} is not a valid HTTP token (RFC 9110 tchar: \
             letters, digits, and !#$%&'*+-.^_`|~ only)"
        )));
    }
    Ok(())
}

/// No control characters: an interior CR/LF would put an extra header line on the wire.
fn check_header_value(name: &str, value: &str, err: &impl Fn(&str) -> io::Error) -> io::Result<()> {
    if let Some(c) = value.chars().find(|c| c.is_control()) {
        return Err(err(&format!(
            "header {name:?} value contains control character {c:?}; CR/LF (or any \
             control char) in a header value is a CRLF-injection / request-smuggling vector"
        )));
    }
    Ok(())
}

/// A `host=` value is a header value that must also look like an authority (`host[:port]`).
fn check_host(value: &str, err: &impl Fn(&str) -> io::Error) -> io::Result<()> {
    check_header_value("Host", value, err)?;
    let is_authority = |b: u8| b.is_ascii_alphanumeric() || b"-._~:[]".contains(&b);
    if let Some(c) = value
        .chars()
        .find(|&c| !c.is_ascii() || !is_authority(c as u8))
    {
        return Err(err(&format!(
            "host {value:?} contains {c:?}, which cannot appear in an authority; a \
             Host value must look like `backend.local` or `backend.local:8080`"
        )));
    }
    Ok(())
}

/// A `prefix=` value lands in the space-delimited request line: no spaces or controls.
fn check_prefix(value: &str, err: &impl Fn(&str) -> io::Error) -> io::Result<()> {
    if let Some(c) = value.chars().find(|&c| c.is_control() || c == ' ') {
        return Err(err(&format!(
            "prefix {value:?} contains {c:?}; whitespace or control characters in a \
             path prefix corrupt the request line (CRLF-injection / bogus HTTP-version)"
        )));
    }
    Ok(())
}

/// `Name:Value` for set-header rules, validated.
fn parse_header_rule(
    key: &str,
    value: &str,
    err: &impl Fn(&str) -> io::Error,
) -> io::Result<(String, String)> {
    // First ':' only, so a value like a URL survives.
    let (name, hv) = value
        .split_once(':')
        .ok_or_else(|| err(&format!("{key} needs Name:Value, got {value:?}")))?;
    let (name, hv) = (name.trim(), hv.trim());
    if name.is_empty() || hv.is_empty() {
        return Err(err(&format!("{key} needs a non-empty name and value")));
    }
    check_not_protected(name, err)?;
    check_header_name(name, err)?;
    check_header_value(name, hv, err)?;
    Ok((name.to_string(), hv.to_string()))
}

impl RewriteRules {
    /// Parse the rewrite options of a route, e.g. `strip=/api;host=backend.local`.
    pub fn from_options(opts: &str, forwarded: bool) -> io::Result<RewriteRules> {
        let err =
            |m: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("rewrite option: {m}"));
        let mut rules = RewriteRules {
            forwarded,
            ..Default::default()
        };

        for raw in opts.split(';') {
            let opt = raw.trim();
            if opt.is_empty() {
                continue; // a trailing `;` is fine
            }
            // First '=' only: values may contain '='.
            let (key, value) = opt
                .split_once('=')
                .ok_or_else(|| err(&format!("{opt:?} must be name=value")))?;
            let (key, value) = (key.trim(), value.trim());
            if value.is_empty() {
                return Err(err(&format!("{key} needs a non-empty value")));
            }

            match key {
                "strip" => {
                    // `/api/` would never match a segment boundary, so drop trailing slashes.
                    // `strip` is only matched, never written, so it needs no CR/LF check.
                    let normalized = value.trim_end_matches('/');
                    if normalized.is_empty() {
                        return Err(err(&format!(
                            "strip {value:?} normalizes to empty and names no path segment"
                        )));
                    }
                    rules.strip = Some(normalized.to_string());
                }
                "prefix" => {
                    check_prefix(value, &err)?;
                    rules.prefix = Some(value.to_string());
                }
                "host" => {
                    check_host(value, &err)?;
                    rules.host = Some(value.to_string());
                }
                "set-header" => rules.set_headers.push(parse_header_rule(key, value, &err)?),
                "set-resp-header" => rules
                    .set_resp_headers
                    .push(parse_header_rule(key, value, &err)?),
                "remove-header" | "remove-resp-header" => {
                    check_not_protected(value, &err)?;
                    check_header_name(value, &err)?;
                    if key == "remove-header" {
                        rules.remove_headers.push(value.to_string());
                    } else {
                        rules.remove_resp_headers.push(value.to_string());
                    }
                }
                other => return Err(err(&format!("unknown option {other:?}"))),
            }
        }
        Ok(rules)
    }

    /// Rewrite the request: path, then `Host`, then forwarded headers, then explicit rules.
    /// Explicit rules run last so an operator can override an injected value.
    pub fn apply_request(&self, req: &mut RequestHead, ctx: &ForwardContext) {
        if self.strip.is_some() || self.prefix.is_some() {
            req.target = self.rewrite_path(&req.target);
        }
        if let Some(h) = &self.host {
            http::set_header(&mut req.headers, "Host", h);
        }
        if self.forwarded {
            self.inject_forwarded(req, ctx);
        }
        // Removals before sets, so a (remove X, set X) pair is predictable.
        for name in &self.remove_headers {
            http::remove_header(&mut req.headers, name);
        }
        for (name, value) in &self.set_headers {
            http::set_header(&mut req.headers, name, value);
        }
    }

    /// Strip then prefix the path, keeping the query. Only origin-form targets (`/...`)
    /// change: rewriting `*` or `http://host/...` would corrupt the request line.
    fn rewrite_path(&self, target: &str) -> String {
        if !target.starts_with('/') {
            return target.to_string();
        }
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target, None),
        };

        let mut out = path.to_string();
        // Only on a segment boundary: `strip=/api` must leave `/apixyz` alone.
        if let Some(s) = &self.strip
            && let Some(rest) = out.strip_prefix(s.as_str())
            && (rest.is_empty() || rest.starts_with('/'))
        {
            out = rest.to_string();
        }
        if let Some(p) = &self.prefix {
            out = format!("{p}{out}");
        }
        if !out.starts_with('/') {
            out.insert(0, '/'); // also turns an empty path into "/"
        }

        match query {
            Some(q) => format!("{out}?{q}"),
            None => out,
        }
    }

    fn inject_forwarded(&self, req: &mut RequestHead, ctx: &ForwardContext) {
        let ip = ctx.client_ip.to_string();

        // Append: keep upstream proxies' chain; the rightmost entry is the one we observed.
        let xff = match http::header(&req.headers, "x-forwarded-for") {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}, {ip}"),
            _ => ip.clone(),
        };
        http::set_header(&mut req.headers, "X-Forwarded-For", &xff);

        // Overwrite: not a chain, so a client-sent value can only be a forgery.
        http::set_header(&mut req.headers, "X-Real-IP", &ip);

        // Overwrite: a client-sent value is unkeyed by the cache, so trusting it allows poisoning.
        // From the original Host, never the rewritten one.
        match ctx.original_host {
            Some(h) => http::set_header(&mut req.headers, "X-Forwarded-Host", h),
            None => http::remove_header(&mut req.headers, "x-forwarded-host"),
        }
        http::set_header(&mut req.headers, "X-Forwarded-Proto", ctx.scheme);
    }

    /// Apply the explicit response rules, removals first.
    pub fn apply_response(&self, resp: &mut ResponseHead) {
        for name in &self.remove_resp_headers {
            http::remove_header(&mut resp.headers, name);
        }
        for (name, value) in &self.set_resp_headers {
            http::set_header(&mut resp.headers, name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{RequestHead, Version};
    use std::net::{IpAddr, Ipv4Addr};

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

    fn req(headers: &[(&str, &str)]) -> RequestHead {
        RequestHead {
            method: "GET".to_string(),
            target: "/users".to_string(),
            version: Version::Http11,
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn ctx<'a>(original_host: Option<&'a str>) -> ForwardContext<'a> {
        ForwardContext {
            client_ip: CLIENT,
            original_host,
            scheme: "http",
        }
    }

    fn get<'a>(r: &'a RequestHead, name: &str) -> Option<&'a str> {
        crate::http::header(&r.headers, name)
    }

    #[test]
    fn xff_appends_to_existing_chain() {
        let mut r = req(&[("X-Forwarded-For", "1.2.3.4")]);
        RewriteRules::default().apply_request(&mut r, &ctx(None));
        assert_eq!(get(&r, "x-forwarded-for"), Some("1.2.3.4, 203.0.113.7"));
    }

    #[test]
    fn xff_created_when_absent() {
        let mut r = req(&[]);
        RewriteRules::default().apply_request(&mut r, &ctx(None));
        assert_eq!(get(&r, "x-forwarded-for"), Some("203.0.113.7"));
    }

    #[test]
    fn x_real_ip_overwrites_forgery() {
        let mut r = req(&[("X-Real-IP", "9.9.9.9")]);
        RewriteRules::default().apply_request(&mut r, &ctx(None));
        assert_eq!(get(&r, "x-real-ip"), Some("203.0.113.7"));
        assert_eq!(
            r.headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("x-real-ip"))
                .count(),
            1,
            "overwrite must not leave a duplicate"
        );
    }

    #[test]
    fn xfh_xfp_overwrite_client_values() {
        let mut r = req(&[]);
        RewriteRules::default().apply_request(&mut r, &ctx(Some("example.com")));
        assert_eq!(get(&r, "x-forwarded-host"), Some("example.com"));
        assert_eq!(get(&r, "x-forwarded-proto"), Some("http"));

        let mut r2 = req(&[
            ("X-Forwarded-Host", "evil.example"),
            ("X-Forwarded-Proto", "https"),
        ]);
        RewriteRules::default().apply_request(&mut r2, &ctx(Some("example.com")));
        assert_eq!(get(&r2, "x-forwarded-host"), Some("example.com"));
        assert_eq!(get(&r2, "x-forwarded-proto"), Some("http"));

        let mut r3 = req(&[("X-Forwarded-Host", "evil.example")]);
        RewriteRules::default().apply_request(&mut r3, &ctx(None));
        assert_eq!(get(&r3, "x-forwarded-host"), None);
    }

    #[test]
    fn no_forwarded_injects_nothing() {
        let mut r = req(&[]);
        RewriteRules {
            forwarded: false,
            ..Default::default()
        }
        .apply_request(&mut r, &ctx(Some("example.com")));
        for h in [
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            assert_eq!(get(&r, h), None, "{h} must not be injected");
        }
    }

    #[test]
    fn set_header_overwrites() {
        let mut h = vec![
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
        ];
        crate::http::set_header(&mut h, "a", "9");
        assert_eq!(crate::http::header(&h, "A"), Some("9"));
        assert_eq!(h.len(), 2, "must overwrite, not append");
    }

    fn rules_path(strip: Option<&str>, prefix: Option<&str>) -> RewriteRules {
        RewriteRules {
            strip: strip.map(str::to_string),
            prefix: prefix.map(str::to_string),
            ..Default::default()
        }
    }

    fn target_after(target: &str, strip: Option<&str>, prefix: Option<&str>) -> String {
        let mut r = req(&[]);
        r.target = target.to_string();
        rules_path(strip, prefix).apply_request(&mut r, &ctx(None));
        r.target
    }

    #[test]
    fn strip_removes_prefix_keeping_query() {
        assert_eq!(
            target_after("/api/users?page=2", Some("/api"), None),
            "/users?page=2"
        );
        assert_eq!(target_after("/api/users", Some("/api"), None), "/users");
    }

    #[test]
    fn strip_whole_path_yields_root() {
        assert_eq!(target_after("/api", Some("/api"), None), "/");
        assert_eq!(target_after("/api?x=1", Some("/api"), None), "/?x=1");
    }

    #[test]
    fn strip_non_matching_is_noop() {
        assert_eq!(
            target_after("/other/users", Some("/api"), None),
            "/other/users"
        );
    }

    #[test]
    fn strip_ignores_non_segment_boundary() {
        assert_eq!(target_after("/apixyz", Some("/api"), None), "/apixyz");
    }

    #[test]
    fn strip_matches_on_segment_boundary() {
        assert_eq!(target_after("/api/users", Some("/api"), None), "/users");
    }

    #[test]
    fn strip_trailing_slash_yields_root() {
        assert_eq!(target_after("/api/", Some("/api"), None), "/");
    }

    #[test]
    fn prefix_prepends_and_composes_after_strip() {
        assert_eq!(target_after("/users", None, Some("/v2")), "/v2/users");
        assert_eq!(
            target_after("/api/users?a=b", Some("/api"), Some("/v2")),
            "/v2/users?a=b"
        );
    }

    #[test]
    fn xfh_reports_original_host_not_rewritten_one() {
        let mut r = req(&[("Host", "example.com")]);
        let rules = RewriteRules {
            host: Some("backend.local".to_string()),
            ..Default::default()
        };
        rules.apply_request(&mut r, &ctx(Some("example.com")));
        assert_eq!(
            get(&r, "host"),
            Some("backend.local"),
            "backend sees the rewritten Host"
        );
        assert_eq!(
            get(&r, "x-forwarded-host"),
            Some("example.com"),
            "but X-Forwarded-Host must preserve what the client asked for"
        );
    }

    #[test]
    fn host_rewrite_replaces_host() {
        let mut r = req(&[("Host", "example.com")]);
        let rules = RewriteRules {
            host: Some("backend.local".to_string()),
            ..Default::default()
        };
        rules.apply_request(&mut r, &ctx(Some("example.com")));
        assert_eq!(get(&r, "host"), Some("backend.local"));
        assert_eq!(
            r.headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
                .count(),
            1,
            "exactly one Host header — duplicates are a smuggling vector"
        );
    }

    #[test]
    fn set_header_rule_overwrites() {
        let mut r = req(&[("X-Env", "dev")]);
        let rules = RewriteRules {
            set_headers: vec![("X-Env".to_string(), "prod".to_string())],
            ..Default::default()
        };
        rules.apply_request(&mut r, &ctx(None));
        assert_eq!(get(&r, "x-env"), Some("prod"));
        assert_eq!(
            r.headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("x-env"))
                .count(),
            1
        );
    }

    #[test]
    fn remove_header_rule_is_case_insensitive() {
        let mut r = req(&[("X-Secret", "shh")]);
        let rules = RewriteRules {
            remove_headers: vec!["x-secret".to_string()],
            ..Default::default()
        };
        rules.apply_request(&mut r, &ctx(None));
        assert_eq!(get(&r, "X-Secret"), None);
    }

    #[test]
    fn explicit_set_header_runs_after_forwarded_injection() {
        // X-Real-IP is always overwritten by injection, so only rules-last can make 10.9.9.9 win.
        let mut r = req(&[]);
        let rules = RewriteRules {
            set_headers: vec![("X-Real-IP".to_string(), "10.9.9.9".to_string())],
            ..Default::default()
        };
        rules.apply_request(&mut r, &ctx(None));
        assert_eq!(
            get(&r, "x-real-ip"),
            Some("10.9.9.9"),
            "an explicit set-header must win over unconditional forwarded injection"
        );

        let mut r2 = req(&[]);
        let rules2 = RewriteRules {
            set_headers: vec![("X-Forwarded-Proto".to_string(), "https".to_string())],
            ..Default::default()
        };
        rules2.apply_request(&mut r2, &ctx(None));
        assert_eq!(get(&r2, "x-forwarded-proto"), Some("https"));
    }

    #[test]
    fn response_header_rules_apply() {
        let mut resp = ResponseHead {
            version: Version::Http11,
            status: 200,
            reason: "OK".to_string(),
            headers: vec![
                ("Server".to_string(), "backend/1.0".to_string()),
                ("X-Cache".to_string(), "MISS".to_string()),
            ],
        };
        let rules = RewriteRules {
            set_resp_headers: vec![("X-Cache".to_string(), "HIT".to_string())],
            remove_resp_headers: vec!["server".to_string()],
            ..Default::default()
        };
        rules.apply_response(&mut resp);
        assert_eq!(crate::http::header(&resp.headers, "x-cache"), Some("HIT"));
        assert_eq!(crate::http::header(&resp.headers, "Server"), None);
    }

    #[test]
    fn options_parse() {
        let r = RewriteRules::from_options(
            " strip=/api ; prefix=/v2 ; host=backend.local ; set-header=X-Env:prod ; \
             remove-header=X-Secret ; set-resp-header=X-Cache:HIT ; remove-resp-header=Server ",
            true,
        )
        .unwrap();
        assert_eq!(r.strip.as_deref(), Some("/api"));
        assert_eq!(r.prefix.as_deref(), Some("/v2"));
        assert_eq!(r.host.as_deref(), Some("backend.local"));
        assert_eq!(
            r.set_headers,
            vec![("X-Env".to_string(), "prod".to_string())]
        );
        assert_eq!(r.remove_headers, vec!["X-Secret".to_string()]);
        assert_eq!(
            r.set_resp_headers,
            vec![("X-Cache".to_string(), "HIT".to_string())]
        );
        assert_eq!(r.remove_resp_headers, vec!["Server".to_string()]);
        assert!(r.forwarded);

        let d = RewriteRules::from_options("", true).unwrap();
        assert!(d.strip.is_none() && d.forwarded);
        let n = RewriteRules::from_options("", false).unwrap();
        assert!(!n.forwarded);

        let u = RewriteRules::from_options("set-header=X-Url:http://a/b", true).unwrap();
        assert_eq!(u.set_headers[0].1, "http://a/b");
    }

    #[test]
    fn options_reject_bad_input() {
        assert!(RewriteRules::from_options("bogus=1", true).is_err());
        assert!(RewriteRules::from_options("strip=", true).is_err());
        assert!(RewriteRules::from_options("prefix=", true).is_err());
        assert!(RewriteRules::from_options("host=", true).is_err());
        assert!(RewriteRules::from_options("set-header=NoColon", true).is_err());
        assert!(RewriteRules::from_options("remove-header=", true).is_err());
        for protected in ["Content-Length", "Transfer-Encoding", "Connection", "Host"] {
            assert!(
                RewriteRules::from_options(&format!("set-header={protected}:x"), true).is_err(),
                "set-header must reject {protected}"
            );
            assert!(
                RewriteRules::from_options(&format!("remove-header={protected}"), true).is_err(),
                "remove-header must reject {protected}"
            );
            assert!(
                RewriteRules::from_options(&format!("set-resp-header={protected}:x"), true)
                    .is_err(),
                "set-resp-header must reject {protected}"
            );
        }
        assert!(RewriteRules::from_options("set-header=content-length:5", true).is_err());
    }

    #[test]
    fn strip_trailing_slash_normalized_at_parse() {
        let a = RewriteRules::from_options("strip=/api/", true).unwrap();
        let b = RewriteRules::from_options("strip=/api", true).unwrap();
        assert_eq!(a.strip, b.strip, "trailing slash must be normalized away");
        assert_eq!(a.strip.as_deref(), Some("/api"));

        let mut r1 = req(&[]);
        r1.target = "/api/users".to_string();
        a.apply_request(&mut r1, &ctx(None));
        let mut r2 = req(&[]);
        r2.target = "/api/users".to_string();
        b.apply_request(&mut r2, &ctx(None));
        assert_eq!(r1.target, r2.target);
        assert_eq!(r1.target, "/users");

        assert!(RewriteRules::from_options("strip=/", true).is_err());
    }

    #[test]
    fn set_header_rejects_crlf_in_value() {
        assert!(
            RewriteRules::from_options("set-header=X-Foo:bar\r\nTransfer-Encoding: chunked", true)
                .is_err(),
            "the reproduced Transfer-Encoding smuggling payload must be refused"
        );
        for payload in [
            "set-header=X-Foo:a\rb",
            "set-header=X-Foo:a\nb",
            "set-header=X-Foo:a\r\nb",
            "set-resp-header=X-Foo:a\r\nEvil: 1",
        ] {
            assert!(
                RewriteRules::from_options(payload, true).is_err(),
                "value with CR/LF must be rejected: {payload:?}"
            );
        }
    }

    #[test]
    fn host_and_prefix_reject_crlf() {
        assert!(
            RewriteRules::from_options("host=x\r\nTransfer-Encoding: chunked", true).is_err(),
            "the reproduced host= Transfer-Encoding smuggling payload must be refused"
        );
        assert!(
            RewriteRules::from_options("host=evil.local\r\nX-Injected: pwned", true).is_err(),
            "a host= header-injection payload must be refused"
        );

        assert!(
            RewriteRules::from_options("prefix=/v2\r\nX-Prefix-Inj: yes", true).is_err(),
            "the reproduced prefix= request-line injection payload must be refused"
        );

        assert!(
            RewriteRules::from_options("host=back end.local", true).is_err(),
            "a space in host= must be refused"
        );
        assert!(
            RewriteRules::from_options("prefix=/v 2", true).is_err(),
            "a space in prefix= must be refused"
        );

        let h = RewriteRules::from_options("host=backend.local", true).unwrap();
        assert_eq!(h.host.as_deref(), Some("backend.local"));
        let hp = RewriteRules::from_options("host=backend.local:8080", true).unwrap();
        assert_eq!(
            hp.host.as_deref(),
            Some("backend.local:8080"),
            "host:port must be accepted"
        );
        let p = RewriteRules::from_options("prefix=/v2", true).unwrap();
        assert_eq!(p.prefix.as_deref(), Some("/v2"));
    }

    #[test]
    fn header_names_must_be_valid_tokens() {
        for bad in [
            "set-header=Foo Bar:x",  // space
            "set-header=Foo\x01:x",  // control char
            "set-header=Föö:x",      // non-ASCII
            "remove-header=Foo Bar", // remove path validated too
        ] {
            assert!(
                RewriteRules::from_options(bad, true).is_err(),
                "invalid header name must be rejected: {bad:?}"
            );
        }

        let ok = RewriteRules::from_options("set-header=X-My_Header.v1:value", true).unwrap();
        assert_eq!(ok.set_headers[0].0, "X-My_Header.v1");
        let ok2 = RewriteRules::from_options("remove-header=X-My_Header.v1", true).unwrap();
        assert_eq!(ok2.remove_headers[0], "X-My_Header.v1");
    }

    #[test]
    fn hop_by_hop_headers_are_protected() {
        for h in ["Upgrade", "TE", "Trailer"] {
            assert!(
                RewriteRules::from_options(&format!("set-header={h}:x"), true).is_err(),
                "set-header must reject hop-by-hop {h}"
            );
            assert!(
                RewriteRules::from_options(&format!("set-resp-header={h}:x"), true).is_err(),
                "set-resp-header must reject hop-by-hop {h}"
            );
            assert!(
                RewriteRules::from_options(&format!("remove-header={h}"), true).is_err(),
                "remove-header must reject hop-by-hop {h}"
            );
            assert!(
                RewriteRules::from_options(&format!("remove-resp-header={h}"), true).is_err(),
                "remove-resp-header must reject hop-by-hop {h}"
            );
        }
    }

    #[test]
    fn non_origin_form_target_is_left_unchanged() {
        assert_eq!(
            target_after("http://evil.com/api/users", Some("/api"), Some("/v2")),
            "http://evil.com/api/users"
        );
        assert_eq!(target_after("*", Some("/api"), Some("/v2")), "*");
    }
}
