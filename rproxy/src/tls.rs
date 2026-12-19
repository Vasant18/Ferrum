//! TLS termination and mutual TLS. The only module that talks to a crypto library.
//!
//! The proxy holds the keys and decrypts; backends receive plain HTTP. The rest of the
//! crate is unchanged because `Conn<S>` is generic over any `AsyncRead + AsyncWrite`.

use std::fs::File;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// A client that never finishes its handshake would otherwise hold a socket forever.
/// Tighter than the head deadline: a handshake has no user think-time.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How strictly the proxy demands a client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ClientAuth {
    #[default]
    Off,
    /// Validate a certificate if presented, admit clients without one. The safe step towards `Required`.
    Optional,
    Required,
}

impl ClientAuth {
    /// Unknown values are an error: a typo must not silently disable client auth.
    pub fn parse(s: &str) -> io::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(ClientAuth::Off),
            "optional" => Ok(ClientAuth::Optional),
            "required" | "require" => Ok(ClientAuth::Required),
            other => Err(bad(format!(
                "unknown --tls-client-auth {other:?} (expected off, optional, or required)"
            ))),
        }
    }

    pub fn needs_ca(self) -> bool {
        matches!(self, ClientAuth::Optional | ClientAuth::Required)
    }
}

/// TLS flags from the CLI, kept as paths so argument parsing stays pure.
#[derive(Clone, Debug, Default)]
pub struct TlsArgs {
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
    pub client_auth: ClientAuth,
}

impl TlsArgs {
    pub fn requested(&self) -> bool {
        self.cert.is_some()
            || self.key.is_some()
            || self.client_ca.is_some()
            || self.client_auth != ClientAuth::Off
    }

    /// The rustls config, `None` for plaintext, or an error for any incoherent flag combination.
    pub fn build(&self) -> io::Result<Option<Arc<ServerConfig>>> {
        if !self.requested() {
            return Ok(None);
        }
        let (cert, key) = match (&self.cert, &self.key) {
            (Some(c), Some(k)) => (c, k),
            (Some(_), None) => return Err(bad("--tls-cert requires --tls-key".into())),
            (None, Some(_)) => return Err(bad("--tls-key requires --tls-cert".into())),
            (None, None) => {
                return Err(bad(
                    "--tls-client-auth/--tls-client-ca require --tls-cert and --tls-key".into(),
                ));
            }
        };
        if self.client_auth.needs_ca() && self.client_ca.is_none() {
            return Err(bad(format!(
                "--tls-client-auth {:?} requires --tls-client-ca (there is nothing to validate \
                 client certificates against without it)",
                self.client_auth
            )));
        }
        // A CA that is never consulted would give a false sense of enforcement.
        if self.client_ca.is_some() && !self.client_auth.needs_ca() {
            return Err(bad(
                "--tls-client-ca given without --tls-client-auth optional|required (the CA would \
                 never be consulted)"
                    .into(),
            ));
        }
        build_server_config(cert, key, self.client_ca.as_deref(), self.client_auth).map(Some)
    }
}

/// Build a `ServerConfig` from PEM files. TLS 1.2 and 1.3 only; rustls has nothing older.
pub fn build_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    client_auth: ClientAuth,
) -> io::Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    warn_if_key_is_readable(key_path);

    // No default provider is installed (default-features = false), so pass it explicitly.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| bad(format!("tls: {e}")))?;

    let builder = match client_auth {
        ClientAuth::Off => builder.with_no_client_auth(),
        mode => {
            let ca = client_ca_path.expect("validated by TlsArgs::build");
            let roots = load_root_store(ca)?;
            let mut verifier = WebPkiClientVerifier::builder(Arc::new(roots));
            if mode == ClientAuth::Optional {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier
                .build()
                .map_err(|e| bad(format!("tls: bad client CA bundle {}: {e}", ca.display())))?;
            builder.with_client_cert_verifier(verifier)
        }
    };

    let mut config = builder.with_single_cert(certs, key).map_err(|e| {
        bad(format!(
            "tls: certificate {} and key {} do not form a usable pair: {e}",
            cert_path.display(),
            key_path.display()
        ))
    })?;

    // HTTP/1.1 only: never let a client negotiate h2, which this proxy cannot parse.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(config))
}

/// Every certificate in a PEM file. No CERTIFICATE block is an error naming the file.
fn read_pem_certs(path: &Path, what: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut rd = BufReader::new(open(path, what)?);
    let certs: Vec<_> = rustls_pemfile::certs(&mut rd)
        .collect::<Result<_, _>>()
        .map_err(|e| bad(format!("tls: bad {what} PEM {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(bad(format!(
            "tls: no CERTIFICATE block found in {what} {}",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    read_pem_certs(path, "certificate")
}

/// Accepts PKCS#8, PKCS#1 (RSA) or SEC1 (EC) keys.
fn load_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    let mut rd = BufReader::new(open(path, "private key")?);
    rustls_pemfile::private_key(&mut rd)
        .map_err(|e| bad(format!("tls: bad private key PEM {}: {e}", path.display())))?
        .ok_or_else(|| {
            bad(format!(
                "tls: no PRIVATE KEY block found in {}",
                path.display()
            ))
        })
}

/// Trust anchors for client certificates. A partly invalid bundle is rejected, not trimmed.
fn load_root_store(path: &Path) -> io::Result<RootCertStore> {
    let cas = read_pem_certs(path, "client CA bundle")?;
    let total = cas.len();
    let mut roots = RootCertStore::empty();
    let (_added, ignored) = roots.add_parsable_certificates(cas);
    if ignored > 0 {
        return Err(bad(format!(
            "tls: {ignored} of {total} certificates in {} are not valid trust anchors",
            path.display()
        )));
    }
    Ok(roots)
}

fn open(path: &Path, what: &str) -> io::Result<File> {
    File::open(path).map_err(|e| bad(format!("tls: cannot read {what} {}: {e}", path.display())))
}

/// Warn, but still start, when the key is readable beyond its owner: secret managers often do this.
#[cfg(unix)]
fn warn_if_key_is_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        crate::warn!(
            "private key {} is mode {:o} — readable beyond its owner; \
             chmod 600 it",
            path.display(),
            mode & 0o777
        );
    }
}

#[cfg(not(unix))]
fn warn_if_key_is_readable(_path: &Path) {}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_auth_parses_accepted_spellings() {
        assert_eq!(ClientAuth::parse("off").unwrap(), ClientAuth::Off);
        assert_eq!(ClientAuth::parse("none").unwrap(), ClientAuth::Off);
        assert_eq!(ClientAuth::parse("optional").unwrap(), ClientAuth::Optional);
        assert_eq!(ClientAuth::parse("required").unwrap(), ClientAuth::Required);
        assert_eq!(ClientAuth::parse("require").unwrap(), ClientAuth::Required);
        assert_eq!(ClientAuth::parse("REQUIRED").unwrap(), ClientAuth::Required);
    }

    #[test]
    fn client_auth_rejects_unknown() {
        assert!(ClientAuth::parse("requried").is_err());
        assert!(ClientAuth::parse("yes").is_err());
        assert!(ClientAuth::parse("").is_err());
    }

    #[test]
    fn needs_ca_only_for_verifying_modes() {
        assert!(!ClientAuth::Off.needs_ca());
        assert!(ClientAuth::Optional.needs_ca());
        assert!(ClientAuth::Required.needs_ca());
    }

    #[test]
    fn no_tls_flags_builds_nothing() {
        let args = TlsArgs::default();
        assert!(!args.requested());
        assert!(args.build().unwrap().is_none());
    }

    #[test]
    fn cert_without_key_is_a_startup_error() {
        let args = TlsArgs {
            cert: Some(PathBuf::from("/nonexistent/c.pem")),
            ..Default::default()
        };
        assert!(args.requested());
        let e = args.build().unwrap_err().to_string();
        assert!(e.contains("--tls-key"), "unexpected message: {e}");
    }

    #[test]
    fn key_without_cert_is_a_startup_error() {
        let args = TlsArgs {
            key: Some(PathBuf::from("/nonexistent/k.pem")),
            ..Default::default()
        };
        let e = args.build().unwrap_err().to_string();
        assert!(e.contains("--tls-cert"), "unexpected message: {e}");
    }

    #[test]
    fn client_auth_without_ca_is_a_startup_error() {
        let args = TlsArgs {
            cert: Some(PathBuf::from("/nonexistent/c.pem")),
            key: Some(PathBuf::from("/nonexistent/k.pem")),
            client_auth: ClientAuth::Required,
            client_ca: None,
        };
        let e = args.build().unwrap_err().to_string();
        assert!(e.contains("--tls-client-ca"), "unexpected message: {e}");
    }

    #[test]
    fn ca_without_client_auth_is_a_startup_error() {
        let args = TlsArgs {
            cert: Some(PathBuf::from("/nonexistent/c.pem")),
            key: Some(PathBuf::from("/nonexistent/k.pem")),
            client_ca: Some(PathBuf::from("/nonexistent/ca.pem")),
            client_auth: ClientAuth::Off,
        };
        let e = args.build().unwrap_err().to_string();
        assert!(e.contains("never be consulted"), "unexpected message: {e}");
    }

    #[test]
    fn client_auth_alone_names_the_missing_cert() {
        let args = TlsArgs {
            client_auth: ClientAuth::Optional,
            ..Default::default()
        };
        let e = args.build().unwrap_err().to_string();
        assert!(e.contains("--tls-cert"), "unexpected message: {e}");
    }

    #[test]
    fn missing_cert_file_names_the_path() {
        let args = TlsArgs {
            cert: Some(PathBuf::from("/nonexistent/ferrum-test-cert.pem")),
            key: Some(PathBuf::from("/nonexistent/ferrum-test-key.pem")),
            ..Default::default()
        };
        let e = args.build().unwrap_err().to_string();
        assert!(
            e.contains("ferrum-test-cert.pem"),
            "unexpected message: {e}"
        );
        assert!(e.contains("certificate"), "unexpected message: {e}");
    }

    #[test]
    fn empty_cert_file_is_rejected() {
        let dir = std::env::temp_dir();
        let path = dir.join("ferrum-empty-cert.pem");
        std::fs::write(&path, b"not a pem file\n").unwrap();
        let e = load_certs(&path).unwrap_err().to_string();
        assert!(e.contains("no CERTIFICATE block"), "unexpected: {e}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn empty_key_file_is_rejected() {
        let dir = std::env::temp_dir();
        let path = dir.join("ferrum-empty-key.pem");
        std::fs::write(&path, b"nothing here\n").unwrap();
        let e = load_private_key(&path).unwrap_err().to_string();
        assert!(e.contains("no PRIVATE KEY block"), "unexpected: {e}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn handshake_deadline_is_tighter_than_head_deadline() {
        assert!(TLS_HANDSHAKE_TIMEOUT < Duration::from_secs(30));
    }
}
