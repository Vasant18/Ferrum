//! Authentication (who are you? → 401) and authorization (may you? → 403) middleware.

use super::{Decision, Middleware, Rejection, ReqCtx};
use crate::http::{self, RequestHead};

/// Strict standard base64. Any non-canonical input is `None`: leniency here is how auth bypasses happen.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let s = s.as_bytes();
    if s.is_empty() || s.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let last_chunk = s.len() / 4 - 1;
    for (i, chunk) in s.chunks(4).enumerate() {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 2 {
            return None;
        }
        // `=` is legal only as trailing padding of the final chunk.
        if pad > 0 && i != last_chunk {
            return None;
        }
        let data = &chunk[..4 - pad];
        if data.contains(&b'=') {
            return None;
        }
        let mut n = 0u32;
        for &b in data {
            n = (n << 6) | val(b)? as u32;
        }
        n <<= 6 * pad;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Constant-time compare for equal lengths, so timing does not reveal where a secret differs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// One accepted credential. Bearer has a `label` so `ctx.identity` is a name, not the token.
#[derive(Clone)]
pub enum Credential {
    Basic { user: String, pass: String },
    Bearer { token: String, label: String },
}

/// Checks the `Authorization` header against the accepted credentials.
pub struct Auth {
    pub creds: Vec<Credential>,
    pub realm: String,
}

impl Auth {
    /// The one 401 for every failure: distinct answers would be a username oracle.
    fn reject_401(&self) -> Decision {
        Decision::Reject(Rejection {
            status: 401,
            reason: "Unauthorized",
            headers: vec![(
                "WWW-Authenticate".to_string(),
                format!("Basic realm=\"{}\"", self.realm),
            )],
            body: "401 Unauthorized\n".to_string(),
        })
    }

    /// Identity for a valid `user:pass` base64 payload.
    fn check_basic(&self, encoded: &str) -> Option<String> {
        let decoded = base64_decode(encoded)?;
        // Split on the first colon: passwords may contain colons.
        let colon = decoded.iter().position(|&b| b == b':')?;
        let (user, pass) = (&decoded[..colon], &decoded[colon + 1..]);
        self.creds.iter().find_map(|c| match c {
            // `&`, not `&&`: a short-circuit would leak timing on the password.
            Credential::Basic { user: u, pass: p }
                if ct_eq(u.as_bytes(), user) & ct_eq(p.as_bytes(), pass) =>
            {
                Some(u.clone())
            }
            _ => None,
        })
    }

    /// Identity (the credential's label) for a valid bearer token.
    fn check_bearer(&self, token: &str) -> Option<String> {
        self.creds.iter().find_map(|c| match c {
            Credential::Bearer { token: t, label } if ct_eq(t.as_bytes(), token.as_bytes()) => {
                Some(label.clone())
            }
            _ => None,
        })
    }
}

impl Middleware for Auth {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn on_request(&self, req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision {
        let Some(authz) = http::header(&req.headers, "authorization") else {
            return self.reject_401();
        };
        let Some((scheme, cred)) = authz.split_once(' ') else {
            return self.reject_401();
        };
        let cred = cred.trim();

        let identity = if scheme.eq_ignore_ascii_case("basic") {
            self.check_basic(cred)
        } else if scheme.eq_ignore_ascii_case("bearer") {
            self.check_bearer(cred)
        } else {
            None
        };
        match identity {
            Some(id) => {
                ctx.identity = Some(id);
                Decision::Continue
            }
            None => self.reject_401(),
        }
    }
}

/// Checks `ctx.identity` (set by `Auth`) against an allowlist.
pub struct Authz {
    pub allowed: Vec<String>,
}

impl Middleware for Authz {
    fn name(&self) -> &'static str {
        "authz"
    }

    fn on_request(&self, _req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision {
        // No identity is a config error caught at startup; refuse with 403 rather than loop on 401.
        let is_allowed = ctx
            .identity
            .as_ref()
            .is_some_and(|id| self.allowed.contains(id));
        if is_allowed {
            return Decision::Continue;
        }
        Decision::Reject(Rejection {
            status: 403,
            reason: "Forbidden",
            headers: vec![],
            body: "403 Forbidden\n".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{RequestHead, Version};

    fn base64_encode_for_test(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }
    fn basic_header(user: &str, pass: &str) -> String {
        format!(
            "Basic {}",
            base64_encode_for_test(format!("{user}:{pass}").as_bytes())
        )
    }
    fn req(auth: Option<&str>) -> RequestHead {
        let headers = auth
            .map(|a| vec![("Authorization".into(), a.into())])
            .unwrap_or_default();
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
    fn basic_auth() -> Auth {
        Auth {
            creds: vec![Credential::Basic {
                user: "admin".into(),
                pass: "s3cret".into(),
            }],
            realm: "ferrum".into(),
        }
    }

    #[test]
    fn valid_basic_passes_and_sets_identity() {
        let mut c = ctx();
        let mut r = req(Some(&basic_header("admin", "s3cret")));
        assert!(matches!(
            basic_auth().on_request(&mut r, &mut c),
            Decision::Continue
        ));
        assert_eq!(c.identity.as_deref(), Some("admin"));
    }

    #[test]
    fn wrong_password_401() {
        let mut c = ctx();
        let mut r = req(Some(&basic_header("admin", "wrong")));
        match basic_auth().on_request(&mut r, &mut c) {
            Decision::Reject(Rejection { status, .. }) => assert_eq!(status, 401),
            _ => panic!("expected 401"),
        }
    }

    #[test]
    fn unknown_user_401_no_oracle() {
        let mut c = ctx();
        let mut r = req(Some(&basic_header("ghost", "s3cret")));
        let Decision::Reject(bad_user) = basic_auth().on_request(&mut r, &mut c) else {
            panic!()
        };
        let mut c2 = ctx();
        let mut r2 = req(Some(&basic_header("admin", "wrong")));
        let Decision::Reject(bad_pass) = basic_auth().on_request(&mut r2, &mut c2) else {
            panic!()
        };
        assert_eq!(bad_user.status, bad_pass.status);
        assert_eq!(bad_user.body, bad_pass.body);
    }

    #[test]
    fn missing_auth_401_with_challenge() {
        let mut c = ctx();
        let mut r = req(None);
        match basic_auth().on_request(&mut r, &mut c) {
            Decision::Reject(rej) => {
                assert_eq!(rej.status, 401);
                let chal = rej
                    .headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case("www-authenticate"));
                assert!(chal.unwrap().1.contains("realm=\"ferrum\""));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn malformed_base64_401_not_panic() {
        let mut c = ctx();
        let mut r = req(Some("Basic !!!not base64!!!"));
        assert!(matches!(
            basic_auth().on_request(&mut r, &mut c),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn basic_payload_without_colon_401() {
        let mut c = ctx();
        let mut r = req(Some(&format!(
            "Basic {}",
            base64_encode_for_test(b"nocolon")
        )));
        assert!(matches!(
            basic_auth().on_request(&mut r, &mut c),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn wrong_scheme_401() {
        let mut c = ctx();
        let mut r = req(Some("Bearer sometoken"));
        assert!(matches!(
            basic_auth().on_request(&mut r, &mut c),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn valid_bearer_passes() {
        let auth = Auth {
            creds: vec![Credential::Bearer {
                token: "tok123".into(),
                label: "svc".into(),
            }],
            realm: "ferrum".into(),
        };
        let mut c = ctx();
        let mut r = req(Some("Bearer tok123"));
        assert!(matches!(
            auth.on_request(&mut r, &mut c),
            Decision::Continue
        ));
        assert_eq!(c.identity.as_deref(), Some("svc"));
        let mut c2 = ctx();
        let mut r2 = req(Some("Bearer wrong"));
        assert!(matches!(
            auth.on_request(&mut r2, &mut c2),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn base64_decoder_roundtrip_and_rejects_garbage() {
        assert_eq!(
            base64_decode(&base64_encode_for_test(b"hello")).unwrap(),
            b"hello"
        );
        assert_eq!(
            base64_decode(&base64_encode_for_test(b"any:pw")).unwrap(),
            b"any:pw"
        );
        assert!(base64_decode("bad!char").is_none());
        assert!(base64_decode("====").is_none());
        assert!(base64_decode("AA==AAAA").is_none()); // padding before the final chunk
        assert!(base64_decode("QQ==QQ==").is_none());
        assert!(base64_decode("A=AA").is_none()); // `=` among data sextets
    }

    #[test]
    fn ct_eq_correctness() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn authz_allows_and_denies_403() {
        let authz = Authz {
            allowed: vec!["admin".into()],
        };
        let mut c = ctx();
        c.identity = Some("admin".into());
        assert!(matches!(
            authz.on_request(&mut req(None), &mut c),
            Decision::Continue
        ));

        let mut c2 = ctx();
        c2.identity = Some("intern".into());
        match authz.on_request(&mut req(None), &mut c2) {
            Decision::Reject(Rejection { status, .. }) => assert_eq!(status, 403),
            _ => panic!("expected 403, not 401 — authenticated but not permitted"),
        }
    }
}
