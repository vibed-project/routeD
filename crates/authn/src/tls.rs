// SPDX-License-Identifier: Apache-2.0
//! The roots routeD's identity clients trust: the client that fetches the
//! Keeper's key set and the PDP client.
//!
//! By default they trust Mozilla's roots, built into routeD. A Keeper or a PDP
//! with a certificate from a private CA needs that CA instead
//! (`--auth-ca-file`).

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig};

/// Roots for the key-set and PDP clients.
#[derive(Clone, Default)]
pub struct TrustRoots(Option<Arc<Vec<Certificate<'static>>>>);

impl TrustRoots {
    /// Mozilla's roots, built into routeD.
    #[must_use]
    pub fn builtin() -> Self {
        Self(None)
    }

    /// The CA certificates in a PEM file, trusted instead of the built-in
    /// roots.
    ///
    /// # Errors
    /// When the file cannot be read, does not parse, or holds no certificate.
    pub fn from_pem_file(path: &Path) -> Result<Self, String> {
        let pem = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        Self::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The CA certificates in PEM text, trusted instead of the built-in roots.
    ///
    /// # Errors
    /// When the text does not parse or holds no certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let mut certs = Vec::new();
        for item in ureq::tls::parse_pem(pem) {
            match item.map_err(|e| format!("not PEM: {e}"))? {
                PemItem::Certificate(c) => certs.push(c),
                _ => return Err("holds something other than certificates".into()),
            }
        }
        if certs.is_empty() {
            return Err("holds no certificate".into());
        }
        Ok(Self(Some(Arc::new(certs))))
    }

    /// How many certificates are trusted instead of the built-in roots; `None`
    /// for the built-in roots.
    #[must_use]
    pub fn custom_len(&self) -> Option<usize> {
        self.0.as_ref().map(|c| c.len())
    }

    /// A ureq TLS config with these roots and the *ring* provider, like the
    /// rest of routeD: two rustls providers in one process leave rustls
    /// without a default.
    #[allow(deprecated)]
    pub(crate) fn tls_config(&self) -> TlsConfig {
        let b = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
        match &self.0 {
            Some(certs) => b.root_certs(RootCerts::Specific(Arc::clone(certs))).build(),
            None => b.build(),
        }
    }
}

impl fmt::Debug for TrustRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.custom_len() {
            None => f.write_str("TrustRoots(builtin)"),
            Some(n) => write!(f, "TrustRoots({n} CA certificates)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;

    use rustls::pki_types::pem::PemObject as _;

    use super::TrustRoots;

    const CA: &str = include_str!("../testdata/private-ca.pem");
    const CERT: &str = include_str!("../testdata/server.pem");
    const KEY: &str = include_str!("../testdata/server.key");

    /// An HTTPS server on 127.0.0.1 with a certificate from the private test
    /// CA, answering every request with `body`. Returns its base URL.
    #[allow(deprecated)] // ring, as in tls_config
    fn https_server(body: &'static str) -> String {
        let cert = rustls::pki_types::CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut buf = [0u8; 4096];
                    if tls.read(&mut buf).is_err() {
                        return; // the client refused our certificate
                    }
                    let _ = write!(
                        tls,
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.flush();
                });
            }
        });
        format!("https://127.0.0.1:{}", addr.port())
    }

    fn get(roots: &TrustRoots, url: &str) -> Result<String, String> {
        let agent = ureq::Agent::config_builder()
            .tls_config(roots.tls_config())
            .build()
            .new_agent();
        let mut resp = agent.get(url).call().map_err(|e| e.to_string())?;
        resp.body_mut().read_to_string().map_err(|e| e.to_string())
    }

    #[test]
    fn the_builtin_roots_refuse_a_private_ca() {
        let url = https_server("{}");
        assert!(get(&TrustRoots::builtin(), &url).is_err());
    }

    #[test]
    fn a_ca_file_makes_a_private_ca_trusted() {
        let url = https_server(r#"{"ok":true}"#);
        let roots = TrustRoots::from_pem(CA.as_bytes()).unwrap();
        assert_eq!(roots.custom_len(), Some(1));
        assert_eq!(get(&roots, &url).unwrap(), r#"{"ok":true}"#);
    }

    #[test]
    fn a_ca_file_replaces_the_builtin_roots() {
        // The server's own certificate is not a CA: trusting it as the only
        // root does not make the chain valid, so nothing else is trusted
        // either.
        let url = https_server("{}");
        let roots = TrustRoots::from_pem(CERT.as_bytes()).unwrap();
        assert!(get(&roots, &url).is_err());
    }

    #[test]
    fn a_ca_file_must_hold_certificates_only() {
        assert!(TrustRoots::from_pem(b"").is_err());
        assert!(TrustRoots::from_pem(b"not pem").is_err());
        assert!(TrustRoots::from_pem(KEY.as_bytes()).is_err());
        let both = format!("{CA}{KEY}");
        assert!(TrustRoots::from_pem(both.as_bytes()).is_err());
        assert!(TrustRoots::from_pem_file(std::path::Path::new("/nonexistent/ca.pem")).is_err());
    }
}
