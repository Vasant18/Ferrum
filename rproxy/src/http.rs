//! HTTP/1.1 message heads and body framing: where the head ends, and where the body ends.

use std::io;

/// Cap on request line plus headers: unbounded buffering of untrusted input is an OOM risk.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub struct RequestHead {
    pub method: String,
    /// Origin-form target, e.g. "/api/users?page=2".
    pub target: String,
    pub version: Version,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct ResponseHead {
    pub version: Version,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    pub fn as_str(&self) -> &'static str {
        match self {
            Version::Http10 => "HTTP/1.0",
            Version::Http11 => "HTTP/1.1",
        }
    }
}

/// How a body is delimited. If proxy and backend disagree, the leftover bytes are a smuggled request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    Length(u64),
    /// Hex-sized chunks until a zero-size chunk.
    Chunked,
    /// Until the peer closes. Responses only.
    UntilClose,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Index just past the first `\r\n\r\n`, or `None` if more bytes are needed.
pub fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_version(s: &str) -> io::Result<Version> {
    match s {
        "HTTP/1.1" => Ok(Version::Http11),
        "HTTP/1.0" => Ok(Version::Http10),
        other => Err(invalid(format!("unsupported HTTP version: {other}"))),
    }
}

/// Split head lines on strict CRLF. Not `str::lines()`: accepting a bare LF is a smuggling vector.
fn split_head_lines(text: &str) -> io::Result<Vec<&str>> {
    let mut out = Vec::new();
    for line in text.split("\r\n") {
        if line.is_empty() {
            break; // the blank line ends the head
        }
        if line.bytes().any(|b| b == b'\n' || b == b'\r') {
            return Err(invalid("bare CR or LF in message head"));
        }
        out.push(line);
    }
    Ok(out)
}

fn parse_header_lines(lines: &[&str]) -> io::Result<Vec<(String, String)>> {
    let mut headers = Vec::with_capacity(lines.len());
    for &line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid(format!("malformed header line: {line:?}")))?;
        // "Host : x" is rejected because lenient parsers disagree about it.
        if name.is_empty() || name.contains(' ') {
            return Err(invalid(format!("malformed header name: {name:?}")));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(headers)
}

fn head_lines(raw: &[u8]) -> io::Result<Vec<&str>> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid("head is not valid UTF-8"))?;
    split_head_lines(text)
}

/// Parse a request head exactly as located by `find_head_end`.
pub fn parse_request_head(raw: &[u8]) -> io::Result<RequestHead> {
    let lines = head_lines(raw)?;
    let request_line = *lines.first().ok_or_else(|| invalid("empty request head"))?;

    let mut parts = request_line.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) if !m.is_empty() && !t.is_empty() => (m, t, v),
        _ => return Err(invalid(format!("malformed request line: {request_line:?}"))),
    };

    Ok(RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        version: parse_version(version)?,
        headers: parse_header_lines(&lines[1..])?,
    })
}

pub fn parse_response_head(raw: &[u8]) -> io::Result<ResponseHead> {
    let lines = head_lines(raw)?;
    let status_line = *lines
        .first()
        .ok_or_else(|| invalid("empty response head"))?;

    let mut parts = status_line.splitn(3, ' ');
    let version = parse_version(parts.next().unwrap_or(""))?;
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| invalid(format!("malformed status line: {status_line:?}")))?;
    let reason = parts.next().unwrap_or("").to_string();

    Ok(ResponseHead {
        version,
        status,
        reason,
        headers: parse_header_lines(&lines[1..])?,
    })
}

/// Case-insensitive header lookup.
pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The target without its query string: `/api/users?page=2` -> `/api/users`.
pub fn target_path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

/// Host without `:port`. IPv6 literals keep their brackets: `[::1]:8080` -> `[::1]`.
pub fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &host[..end + 2];
    }
    host.rsplit_once(':').map_or(host, |(h, _port)| h)
}

pub fn count_header(headers: &[(String, String)], name: &str) -> usize {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .count()
}

pub fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
}

/// Replace every value for `name`, so applying a rule twice never creates a duplicate header.
pub fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    // Debug-only tripwire. The real CR/LF guard is parse-time validation in rewrite.rs.
    debug_assert!(
        !value.bytes().any(|b| b == b'\r' || b == b'\n'),
        "set_header value for {name:?} contains CR/LF ({value:?}): a CRLF-injection \
         vector must be rejected at parse time before reaching set_header"
    );
    remove_header(headers, name);
    headers.push((name.to_string(), value.to_string()));
}

/// ASCII digits only: `+5`, `5, 5` and hex are framing-desync attempts.
fn parse_content_length(s: &str) -> io::Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(format!("invalid Content-Length: {s:?}")));
    }
    s.parse()
        .map_err(|_| invalid(format!("Content-Length out of range: {s:?}")))
}

/// Framing from Content-Length / Transfer-Encoding, or `None` when neither is present.
fn declared_framing(headers: &[(String, String)]) -> io::Result<Option<BodyFraming>> {
    let cl_count = count_header(headers, "content-length");
    let te_count = count_header(headers, "transfer-encoding");
    if cl_count > 1 {
        return Err(invalid("multiple Content-Length headers"));
    }
    if te_count > 1 {
        return Err(invalid("multiple Transfer-Encoding headers"));
    }
    if cl_count > 0 && te_count > 0 {
        return Err(invalid("both Transfer-Encoding and Content-Length present"));
    }

    if let Some(te) = header(headers, "transfer-encoding") {
        if te.eq_ignore_ascii_case("chunked") {
            return Ok(Some(BodyFraming::Chunked));
        }
        return Err(invalid(format!("unsupported Transfer-Encoding: {te:?}")));
    }
    if let Some(cl) = header(headers, "content-length") {
        let n = parse_content_length(cl)?;
        return Ok(Some(if n == 0 {
            BodyFraming::None
        } else {
            BodyFraming::Length(n)
        }));
    }
    Ok(None)
}

/// A request without length information has no body.
pub fn request_body_framing(head: &RequestHead) -> io::Result<BodyFraming> {
    Ok(declared_framing(&head.headers)?.unwrap_or(BodyFraming::None))
}

/// A response without length information runs until close (HTTP/1.0 style).
pub fn response_body_framing(req_method: &str, head: &ResponseHead) -> io::Result<BodyFraming> {
    let is_bodiless = req_method.eq_ignore_ascii_case("HEAD")
        || head.status / 100 == 1
        || head.status == 204
        || head.status == 304;
    if is_bodiless {
        return Ok(BodyFraming::None);
    }
    Ok(declared_framing(&head.headers)?.unwrap_or(BodyFraming::UntilClose))
}

/// HTTP/1.1 defaults to keep-alive, HTTP/1.0 to close.
pub fn wants_keep_alive(version: Version, headers: &[(String, String)]) -> bool {
    match header(headers, "connection") {
        Some(v) if v.eq_ignore_ascii_case("close") => false,
        Some(v) if v.eq_ignore_ascii_case("keep-alive") => true,
        _ => version == Version::Http11,
    }
}

fn write_head(start_line: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub fn write_request_head(head: &RequestHead) -> Vec<u8> {
    let start = format!("{} {} {}", head.method, head.target, head.version.as_str());
    write_head(&start, &head.headers)
}

pub fn write_response_head(head: &ResponseHead) -> Vec<u8> {
    let start = format!("{} {} {}", head.version.as_str(), head.status, head.reason);
    write_head(&start, &head.headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_head_end() {
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\nBODY"), Some(18));
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\nHost: x"), None);
    }

    #[test]
    fn parses_request_head() {
        let raw = b"POST /api?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        let head = parse_request_head(raw).unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/api?x=1");
        assert_eq!(head.version, Version::Http11);
        assert_eq!(header(&head.headers, "HOST"), Some("example.com"));
        assert_eq!(request_body_framing(&head).unwrap(), BodyFraming::Length(5));
    }

    #[test]
    fn rejects_malformed_request_line() {
        assert!(parse_request_head(b"GET /\r\n\r\n").is_err());
        assert!(parse_request_head(b"GET / HTTP/2.0\r\n\r\n").is_err());
        assert!(parse_request_head(b"\r\n\r\n").is_err());
    }

    #[test]
    fn rejects_space_before_colon() {
        let raw = b"GET / HTTP/1.1\r\nHost : evil\r\n\r\n";
        assert!(parse_request_head(raw).is_err());
    }

    #[test]
    fn rejects_bare_lf_between_headers() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\nSmuggled: y\r\n\r\n";
        assert!(parse_request_head(raw).is_err());
    }

    #[test]
    fn rejects_bare_cr_in_header() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\rSmuggled: y\r\n\r\n";
        assert!(parse_request_head(raw).is_err());
    }

    #[test]
    fn rejects_duplicate_content_length() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n";
        let head = parse_request_head(raw).unwrap();
        assert!(request_body_framing(&head).is_err());
    }

    #[test]
    fn rejects_duplicate_transfer_encoding() {
        let raw =
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n";
        let head = parse_request_head(raw).unwrap();
        assert!(request_body_framing(&head).is_err());
    }

    #[test]
    fn rejects_non_numeric_content_length() {
        // Surrounding whitespace is trimmed by the header parser, so "5 " is valid.
        for bad in ["5, 5", "+5", "0x5", "5 5", "five", ""] {
            let raw = format!("POST / HTTP/1.1\r\nContent-Length: {bad}\r\n\r\n");
            let head = parse_request_head(raw.as_bytes()).unwrap();
            assert!(
                request_body_framing(&head).is_err(),
                "should reject Content-Length {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_cl_plus_te() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
        let head = parse_request_head(raw).unwrap();
        assert!(request_body_framing(&head).is_err());
    }

    #[test]
    fn chunked_request_framing() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let head = parse_request_head(raw).unwrap();
        assert_eq!(request_body_framing(&head).unwrap(), BodyFraming::Chunked);
    }

    #[test]
    fn parses_response_head() {
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n";
        let head = parse_response_head(raw).unwrap();
        assert_eq!(head.status, 404);
        assert_eq!(head.reason, "Not Found");
        assert_eq!(
            response_body_framing("GET", &head).unwrap(),
            BodyFraming::Length(9)
        );
    }

    #[test]
    fn head_and_204_have_no_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        let head = parse_response_head(raw).unwrap();
        assert_eq!(
            response_body_framing("HEAD", &head).unwrap(),
            BodyFraming::None
        );

        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let head = parse_response_head(raw).unwrap();
        assert_eq!(
            response_body_framing("GET", &head).unwrap(),
            BodyFraming::None
        );
    }

    #[test]
    fn response_without_length_is_until_close() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: old\r\n\r\n";
        let head = parse_response_head(raw).unwrap();
        assert_eq!(
            response_body_framing("GET", &head).unwrap(),
            BodyFraming::UntilClose
        );
    }

    #[test]
    fn extracts_target_path() {
        assert_eq!(target_path("/api/users?page=2"), "/api/users");
        assert_eq!(target_path("/health"), "/health");
        assert_eq!(target_path("/?x=1"), "/");
    }

    #[test]
    fn strips_host_port() {
        assert_eq!(host_without_port("example.com:8080"), "example.com");
        assert_eq!(host_without_port("example.com"), "example.com");
        assert_eq!(host_without_port("[::1]:8080"), "[::1]");
        assert_eq!(host_without_port("[::1]"), "[::1]");
    }

    #[test]
    fn keep_alive_defaults() {
        let h11: Vec<(String, String)> = vec![];
        assert!(wants_keep_alive(Version::Http11, &h11));
        assert!(!wants_keep_alive(Version::Http10, &h11));
        let close = vec![("Connection".to_string(), "close".to_string())];
        assert!(!wants_keep_alive(Version::Http11, &close));
        let ka = vec![("Connection".to_string(), "keep-alive".to_string())];
        assert!(wants_keep_alive(Version::Http10, &ka));
    }
}
