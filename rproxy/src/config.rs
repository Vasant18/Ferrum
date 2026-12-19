//! Config file: a small TOML subset lowered onto CLI arguments, so every value has one parser.
//!
//! `max-conns = 10000` becomes `--max-conns 10000`, an `[upstreams]` entry becomes
//! `--upstream NAME=SPEC`, and each `routes` element becomes a positional route spec.
//! Real CLI args are appended after the file's, so the CLI wins.
//!
//! Supported: top-level `key = value` (quoted string, integer, `true`/`false`), one
//! `[upstreams]` table, one `routes` string array, `#` comments. Anything else, and any
//! duplicate key, is an error with a line number.

use std::collections::HashSet;
use std::io;
use std::path::Path;

/// Keys that become `--key VALUE`. An unknown key fails here; a stale one fails in `main.rs`.
const VALUE_KEYS: &[&str] = &[
    "listen",
    "admin",
    "log-level",
    "backend-timeout",
    "pool-max-idle",
    "pool-idle-timeout",
    "hc-interval",
    "hc-timeout",
    "hc-backoff-base",
    "hc-backoff-max",
    "hc-fail",
    "hc-success",
    "tls-cert",
    "tls-key",
    "tls-client-ca",
    "tls-client-auth",
    "max-conns",
    "max-conns-per-ip",
    "max-body",
    "max-headers",
    "allow-cidr",
    "deny-cidr",
    "cache-max-bytes",
    "cache-max-entries",
    "cache-max-body",
    "drain-timeout",
];

/// Keys that become a bare `--key` when `true`, and nothing when `false`.
const SWITCH_KEYS: &[&str] = &[
    "no-forwarded",
    "no-request-id",
    "no-access-log",
    "log-plain",
];

/// A parsed config file, ready to merge with the real CLI.
#[derive(Debug)]
pub struct FileConfig {
    /// Positional on the CLI, so `main` applies it only when the CLI gave none.
    pub listen: Option<String>,
    /// Flags, then `--upstream` pairs, then route specs.
    pub args: Vec<String>,
}

fn err(line_no: usize, msg: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("config line {line_no}: {msg}"),
    )
}

/// Read and lower a config file. Errors carry the 1-based line number.
pub fn load(path: &Path) -> io::Result<FileConfig> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| io::Error::new(e.kind(), format!("config {}: {e}", path.display())))?;
    parse(&text)
}

/// Sizes (`64m`) and durations (`30s`) must be quoted; their grammar lives in the CLI parser.
enum Value {
    Str(String),
    Bool(bool),
    Int(String), // kept as text: the CLI parser re-parses it
}

fn parse_value(raw: &str, line_no: usize) -> io::Result<Value> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(err(line_no, format!("unterminated string {raw:?}")));
        };
        if inner.contains('"') {
            return Err(err(
                line_no,
                "escaped quotes are outside the subset; simplify the value",
            ));
        }
        return Ok(Value::Str(inner.to_string()));
    }
    match raw {
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(Value::Int(raw.to_string()))
        }
        _ => Err(err(
            line_no,
            format!("value {raw:?} is not a quoted string, integer, or bool"),
        )),
    }
}

/// Strip a trailing `#` comment, but not one inside a quoted string.
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse(text: &str) -> io::Result<FileConfig> {
    let mut lowering = Lowering::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if !line.is_empty() {
            lowering.read_line(line, idx + 1)?;
        }
    }
    if lowering.in_routes_array {
        return Err(err(
            text.lines().count(),
            "routes array is never closed (missing ])",
        ));
    }
    Ok(lowering.finish())
}

#[derive(Default, PartialEq)]
enum Section {
    #[default]
    Top,
    Upstreams,
}

#[derive(Default)]
struct Lowering {
    section: Section,
    in_routes_array: bool,
    seen_keys: HashSet<String>,
    listen: Option<String>,
    flag_args: Vec<String>,
    upstream_args: Vec<String>,
    route_specs: Vec<String>,
}

impl Lowering {
    fn read_line(&mut self, line: &str, line_no: usize) -> io::Result<()> {
        if self.in_routes_array {
            return self.read_routes_array_line(line, line_no);
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            return self.enter_section(name.trim(), line_no);
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(err(line_no, format!("expected key = value, got {line:?}")));
        };
        let (key, value) = (key.trim(), value.trim());

        // Accepted under [upstreams] too: "pools first, then routes" is the natural order.
        if key == "routes" {
            return self.read_routes(value, line_no);
        }
        match self.section {
            Section::Upstreams => self.read_upstream(key, value, line_no),
            Section::Top => self.read_top_key(key, value, line_no),
        }
    }

    fn enter_section(&mut self, name: &str, line_no: usize) -> io::Result<()> {
        if name != "upstreams" {
            return Err(err(
                line_no,
                format!("unknown section [{name}] (only [upstreams] exists)"),
            ));
        }
        self.section = Section::Upstreams;
        Ok(())
    }

    fn read_routes(&mut self, value: &str, line_no: usize) -> io::Result<()> {
        if !self.seen_keys.insert("routes".to_string()) {
            return Err(err(line_no, "duplicate key \"routes\""));
        }
        if value == "[" {
            self.in_routes_array = true;
            return Ok(());
        }
        let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
            return Err(err(line_no, "routes must be an array: routes = [ ... ]"));
        };
        for item in split_array_items(inner) {
            let item = item.trim();
            if !item.is_empty() {
                self.push_route(item, line_no)?;
            }
        }
        Ok(())
    }

    fn read_routes_array_line(&mut self, line: &str, line_no: usize) -> io::Result<()> {
        if line == "]" {
            self.in_routes_array = false;
            return Ok(());
        }
        let item = line.strip_suffix(',').unwrap_or(line).trim();
        self.push_route(item, line_no)
    }

    fn push_route(&mut self, item: &str, line_no: usize) -> io::Result<()> {
        match parse_value(item, line_no)? {
            Value::Str(spec) => {
                self.route_specs.push(spec);
                Ok(())
            }
            _ => Err(err(line_no, "routes array elements must be quoted strings")),
        }
    }

    fn read_upstream(&mut self, name: &str, value: &str, line_no: usize) -> io::Result<()> {
        if !self.seen_keys.insert(format!("upstream:{name}")) {
            return Err(err(line_no, format!("duplicate upstream {name:?}")));
        }
        let Value::Str(spec) = parse_value(value, line_no)? else {
            return Err(err(line_no, "upstream specs must be quoted strings"));
        };
        self.upstream_args.push("--upstream".to_string());
        self.upstream_args.push(format!("{name}={spec}"));
        Ok(())
    }

    fn read_top_key(&mut self, key: &str, value: &str, line_no: usize) -> io::Result<()> {
        if !self.seen_keys.insert(key.to_string()) {
            return Err(err(
                line_no,
                format!("duplicate key {key:?} (last-wins hides config drift; remove one)"),
            ));
        }
        if key == "listen" {
            let Value::Str(addr) = parse_value(value, line_no)? else {
                return Err(err(line_no, "listen must be a quoted string"));
            };
            self.listen = Some(addr);
            return Ok(());
        }
        if VALUE_KEYS.contains(&key) {
            let text = match parse_value(value, line_no)? {
                Value::Str(s) | Value::Int(s) => s,
                Value::Bool(_) => {
                    return Err(err(line_no, format!("{key} takes a value, not a boolean")));
                }
            };
            self.flag_args.push(format!("--{key}"));
            self.flag_args.push(text);
            return Ok(());
        }
        if SWITCH_KEYS.contains(&key) {
            match parse_value(value, line_no)? {
                Value::Bool(true) => self.flag_args.push(format!("--{key}")),
                Value::Bool(false) => {}
                _ => return Err(err(line_no, format!("{key} is a switch: true or false"))),
            }
            return Ok(());
        }
        Err(err(line_no, format!("unknown key {key:?}")))
    }

    /// Lowered in CLI order: flags, upstream declarations, then positional route specs.
    fn finish(self) -> FileConfig {
        let mut args = self.flag_args;
        args.extend(self.upstream_args);
        args.extend(self.route_specs);
        FileConfig {
            listen: self.listen,
            args,
        }
    }
}

/// Split single-line array items on commas outside quotes.
fn split_array_items(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_str = false;
    for c in inner.chars() {
        match c {
            '"' => {
                in_str = !in_str;
                current.push(c);
            }
            ',' if !in_str => items.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        items.push(current);
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> io::Result<FileConfig> {
        parse(text)
    }

    #[test]
    fn full_file_lowers_in_cli_order() {
        let cfg = p(r#"
# ferrum.toml
listen = "127.0.0.1:8080"
admin = "127.0.0.1:9100"     # observability plane
max-conns = 5000
no-access-log = true
log-plain = false

[upstreams]
api = "127.0.0.1:9001,127.0.0.1:9002;health=/health"

routes = [
  "/api/**=api;cache=60",
  "/=api",
]
"#)
        .unwrap();
        assert_eq!(cfg.listen.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(
            cfg.args,
            vec![
                "--admin",
                "127.0.0.1:9100",
                "--max-conns",
                "5000",
                "--no-access-log",
                "--upstream",
                "api=127.0.0.1:9001,127.0.0.1:9002;health=/health",
                "/api/**=api;cache=60",
                "/=api",
            ]
        );
    }

    #[test]
    fn single_line_routes_array() {
        let cfg = p(r#"routes = ["/a=127.0.0.1:9001", "/b=127.0.0.1:9002"]"#).unwrap();
        assert_eq!(cfg.args, vec!["/a=127.0.0.1:9001", "/b=127.0.0.1:9002"]);
    }

    #[test]
    fn duplicate_key_is_an_error_not_last_wins() {
        let e = p("max-conns = 1\nmax-conns = 2\n").unwrap_err();
        assert!(e.to_string().contains("line 2"), "{e}");
        assert!(e.to_string().contains("duplicate"), "{e}");
    }

    #[test]
    fn duplicate_routes_is_an_error_in_any_section() {
        let top = "routes = [\"/a=127.0.0.1:1\"]\nroutes = [\"/b=127.0.0.1:2\"]\n";
        assert!(
            p(top)
                .unwrap_err()
                .to_string()
                .contains("duplicate key \"routes\"")
        );
        let mixed = "routes = [\"/a=127.0.0.1:1\"]\n[upstreams]\nroutes = [\"/b=127.0.0.1:2\"]\n";
        assert!(
            p(mixed)
                .unwrap_err()
                .to_string()
                .contains("duplicate key \"routes\"")
        );
    }

    #[test]
    fn duplicate_upstream_is_an_error() {
        let e = p("[upstreams]\napi = \"127.0.0.1:1\"\napi = \"127.0.0.1:2\"\n").unwrap_err();
        assert!(e.to_string().contains("duplicate upstream"), "{e}");
    }

    #[test]
    fn unknown_key_and_section_are_loud() {
        let e = p("max_conns = 1\n").unwrap_err(); // underscore, not hyphen
        assert!(e.to_string().contains("unknown key"), "{e}");
        let e = p("[middleware]\n").unwrap_err();
        assert!(e.to_string().contains("unknown section"), "{e}");
    }

    #[test]
    fn value_shapes() {
        assert!(
            p("max-conns = true\n")
                .unwrap_err()
                .to_string()
                .contains("takes a value")
        );
        assert!(
            p("no-access-log = \"yes\"\n")
                .unwrap_err()
                .to_string()
                .contains("switch")
        );
        let cfg = p("max-body = \"64m\"\nbackend-timeout = \"30s\"\n").unwrap();
        assert_eq!(
            cfg.args,
            vec!["--max-body", "64m", "--backend-timeout", "30s"]
        );
        assert!(
            p("max-body = 64m\n")
                .unwrap_err()
                .to_string()
                .contains("not a quoted string")
        );
    }

    #[test]
    fn comments_and_hash_inside_strings() {
        let cfg = p("listen = \"127.0.0.1:8080\" # the front door\n").unwrap();
        assert_eq!(cfg.listen.as_deref(), Some("127.0.0.1:8080"));
        let cfg = p(r##"routes = ["/x=127.0.0.1:9001;realm=a#b"]"##).unwrap();
        assert_eq!(cfg.args, vec!["/x=127.0.0.1:9001;realm=a#b"]);
    }

    #[test]
    fn unterminated_forms() {
        assert!(
            p("listen = \"127.0.0.1\n")
                .unwrap_err()
                .to_string()
                .contains("unterminated")
        );
        let e = p("routes = [\n  \"/a=127.0.0.1:9001\",\n").unwrap_err();
        assert!(e.to_string().contains("never closed"), "{e}");
    }

    #[test]
    fn switch_false_is_a_noop() {
        let cfg = p("no-request-id = false\n").unwrap();
        assert!(cfg.args.is_empty());
    }

    #[test]
    fn error_carries_line_number() {
        let e = p("listen = \"ok\"\n\nbogus-key = 1\n").unwrap_err();
        assert!(e.to_string().contains("line 3"), "{e}");
    }
}
