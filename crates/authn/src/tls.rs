// SPDX-License-Identifier: Apache-2.0

//! The certificate authorities routeD trusts for its outbound HTTPS calls to
//! the Keeper's key set and the PDP (ADR-0031).
//!
//! By default these clients trust the Mozilla roots compiled into the binary.
//! An operator whose Keeper or PDP has a certificate from a private CA
//! supplies that CA as a PEM bundle; the bundle then replaces the built-in
//! roots for those two clients, so a private CA does not widen trust to the
//! public web and the public roots do not widen trust to the internal CA.

use std::{path::Path, sync::Arc};

use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};

/// Trust anchors read from a PEM bundle.
#[derive(Clone)]
pub struct CaBundle(RootCerts);

impl std::fmt::Debug for CaBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaBundle")
    }
}

impl CaBundle {
    /// Read the certificates in `path`.
    ///
    /// # Errors
    /// When the file cannot be read, is not valid PEM, or holds no certificate.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let pem = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Read the certificates in a PEM document. Items that are not
    /// certificates (a stray key block) are ignored.
    ///
    /// # Errors
    /// When the document is not valid PEM or holds no certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let mut certs: Vec<Certificate<'static>> = Vec::new();
        for item in parse_pem(pem) {
            if let PemItem::Certificate(c) = item.map_err(|e| e.to_string())? {
                certs.push(c);
            }
        }
        if certs.is_empty() {
            return Err("no CERTIFICATE block found".into());
        }
        Ok(Self(RootCerts::Specific(Arc::new(certs))))
    }
}

/// The client TLS settings: ring, like the rest of routeD (two rustls
/// providers in one process leave rustls without a default), and the given
/// roots, or the built-in ones.
#[allow(deprecated)]
pub(crate) fn client_config(ca: Option<&CaBundle>) -> TlsConfig {
    let b = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
    match ca {
        Some(CaBundle(roots)) => b.root_certs(roots.clone()).build(),
        None => b.build(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bundle_without_a_certificate_is_refused() {
        assert!(CaBundle::from_pem(b"").is_err());
        assert!(CaBundle::from_pem(b"not pem at all").is_err());
    }

    #[test]
    fn a_missing_file_names_the_path() {
        let e = CaBundle::from_file(Path::new("/nonexistent/ca.pem")).unwrap_err();
        assert!(e.contains("/nonexistent/ca.pem"), "{e}");
    }
}
