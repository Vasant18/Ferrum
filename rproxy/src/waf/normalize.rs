//! Decode first, judge after: undo the encoding tricks that hide attacks from byte-level rules.

/// Evasion signs found while decoding. Each scores on its own: honest clients do neither.
#[derive(Default, Debug, PartialEq)]
pub struct NormFlags {
    pub double_encoded: bool,
    pub null_byte: bool,
}

/// One percent-decoding pass. Broken escapes (`%q1`, a trailing `%2`) stay literal.
/// Returns the text and whether anything was decoded.
fn percent_decode_once(s: &str, plus_is_space: bool) -> (String, bool) {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let decoded = match bytes[i] {
            b'%' => bytes
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()),
            _ => None,
        };
        if let Some(b) = decoded {
            out.push(b);
            changed = true;
            i += 3;
        } else if plus_is_space && bytes[i] == b'+' {
            out.push(b' ');
            changed = true;
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), changed)
}

/// The few HTML entities used to sneak brackets and quotes past filters. Not an HTML parser.
fn entity_decode(s: &str) -> String {
    let mut out = s.to_string();
    for (ent, ch) in [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&apos;", "'"),
        ("&#x27;", "'"),
        ("&#39;", "'"),
        ("&#x3c;", "<"),
        ("&#60;", "<"),
        ("&#x3e;", ">"),
        ("&#62;", ">"),
    ] {
        if out.contains(ent) {
            out = out.replace(ent, ch);
        }
    }
    out
}

/// Percent-decode twice (a change on the second pass is double encoding), decode
/// entities, lowercase, drop null bytes and collapse whitespace runs to one space.
pub fn normalize(raw: &str, plus_is_space: bool) -> (String, NormFlags) {
    let mut flags = NormFlags::default();
    let (once, _) = percent_decode_once(raw, plus_is_space);
    let (twice, changed_again) = percent_decode_once(&once, false);
    flags.double_encoded = changed_again;
    let mut text = entity_decode(&twice).to_lowercase();
    if text.contains('\0') {
        flags.null_byte = true;
        text = text.replace('\0', "");
    }
    // One pattern then matches every spacing of e.g. "union select".
    let mut collapsed = String::with_capacity(text.len());
    let mut last_ws = false;
    for c in text.chars() {
        if c.is_whitespace() {
            if !last_ws {
                collapsed.push(' ');
            }
            last_ws = true;
        } else {
            collapsed.push(c);
            last_ws = false;
        }
    }
    (collapsed, flags)
}

/// Resolve `.` and `..` in a decoded path. Also returns whether a `..` tried to climb
/// above the root: the attempt counts even when the final path looks innocent.
pub fn canonicalize_path(path: &str) -> (String, bool) {
    let mut segments: Vec<&str> = Vec::new();
    let mut climbed = false;
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    climbed = true;
                }
            }
            s => segments.push(s),
        }
    }
    (format!("/{}", segments.join("/")), climbed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_single_and_double() {
        let (t, f) = normalize("%27%20or%201=1", false);
        assert_eq!(t, "' or 1=1");
        assert!(!f.double_encoded);
        let (t, f) = normalize("%2527", false); // %25 = '%', second pass %27 = '
        assert_eq!(t, "'");
        assert!(f.double_encoded);
    }

    #[test]
    fn plus_space_entities_case_whitespace_null() {
        let (t, _) = normalize("a+b", true);
        assert_eq!(t, "a b");
        let (t, _) = normalize("a+b", false);
        assert_eq!(t, "a+b"); // + is data outside query strings
        let (t, _) = normalize("&lt;SCRIPT&gt;", false);
        assert_eq!(t, "<script>");
        let (t, _) = normalize("UNION\t\n  SELECT", false);
        assert_eq!(t, "union select");
        let (t, f) = normalize("abc%00def", false);
        assert_eq!(t, "abcdef");
        assert!(f.null_byte);
    }

    #[test]
    fn broken_escapes_stay_literal() {
        let (t, _) = normalize("100%zz%2", false);
        assert_eq!(t, "100%zz%2");
        let (t, _) = normalize("50%", false);
        assert_eq!(t, "50%");
    }

    #[test]
    fn canonicalization_and_climb() {
        assert_eq!(canonicalize_path("/a/./b/../c"), ("/a/c".into(), false));
        assert_eq!(
            canonicalize_path("/a/../../etc/passwd"),
            ("/etc/passwd".into(), true)
        );
        assert_eq!(canonicalize_path("/..//../x"), ("/x".into(), true));
        assert_eq!(
            canonicalize_path("/normal/path"),
            ("/normal/path".into(), false)
        );
    }
}
