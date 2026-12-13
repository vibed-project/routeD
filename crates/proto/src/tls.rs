// SPDX-License-Identifier: Apache-2.0
//! Mutual TLS for `SnapshotService` (ADR-0021).
//!
//! Both sides read PEM material from one directory, matching the layout of
//! a Kubernetes TLS secret plus the issuing CA:
//!
//! - `tls.crt` / `tls.key` - this side's identity
//! - `ca.crt` - the CA that signed the *peer's* certificate
//!
//! The server requires client certificates signed by `ca.crt`; the client
//! verifies the server against `ca.crt` and presents its own identity.
//! Plain TCP remains the default when no directory is configured - snapshot
//! distribution inside one trusted cluster network predates this and keeps
//! working unchanged.
//!
//! Certificates are reloaded without a restart (ADR-0026): servers use
//! [`ReloadingServerTls`], which re-reads the directory for new connections
//! when its files change, and clients call [`client_mtls`] on every
//! (re)connect. Established connections keep the session they negotiated.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::Stream;
use tonic::transport::{Certificate, ClientTlsConfig, Identity, ServerTlsConfig};

/// Failure to assemble a TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsConfigError {
    /// A PEM file was missing or unreadable.
    #[error("reading {name} from {dir}: {source}")]
    Read {
        /// File name within the directory.
        name: &'static str,
        /// The configured directory.
        dir: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The files were read but do not form a usable configuration
    /// (malformed PEM, no certificate, a key that does not match).
    #[error("TLS material in {dir}: {reason}")]
    Invalid {
        /// The configured directory.
        dir: String,
        /// What is wrong.
        reason: String,
    },
}

fn read(dir: &Path, name: &'static str) -> Result<Vec<u8>, TlsConfigError> {
    std::fs::read(dir.join(name)).map_err(|source| TlsConfigError::Read {
        name,
        dir: dir.display().to_string(),
        source,
    })
}

/// Server-side mTLS: present `tls.crt`/`tls.key`, require client
/// certificates signed by `ca.crt`.
///
/// # Errors
/// [`TlsConfigError`] when a PEM file cannot be read.
pub fn server_mtls(dir: &Path) -> Result<ServerTlsConfig, TlsConfigError> {
    let identity = Identity::from_pem(read(dir, "tls.crt")?, read(dir, "tls.key")?);
    let ca = Certificate::from_pem(read(dir, "ca.crt")?);
    Ok(ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(ca)
        .client_auth_optional(false))
}

/// Client-side mTLS: verify the server against `ca.crt`, present
/// `tls.crt`/`tls.key`. `domain` overrides the name checked against the
/// server certificate when it differs from the dial address (for example
/// dialing a port-forward).
///
/// # Errors
/// [`TlsConfigError`] when a PEM file cannot be read.
pub fn client_mtls(dir: &Path, domain: Option<&str>) -> Result<ClientTlsConfig, TlsConfigError> {
    let identity = Identity::from_pem(read(dir, "tls.crt")?, read(dir, "tls.key")?);
    let ca = Certificate::from_pem(read(dir, "ca.crt")?);
    let mut config = ClientTlsConfig::new().identity(identity).ca_certificate(ca);
    if let Some(domain) = domain {
        config = config.domain_name(domain);
    }
    Ok(config)
}

/// Whether a [`ReloadingServerTls`] requires client certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// Require a client certificate signed by `ca.crt` (snapshot mTLS).
    Required,
    /// No client certificates; `ca.crt` is not read (admission webhook).
    None,
}

/// How long a TLS handshake may take before the connection is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A server TLS configuration that follows its directory.
///
/// [`Self::current`] re-reads the PEM files at most once per check interval
/// and rebuilds the configuration when their bytes changed, so a rotated
/// Kubernetes secret (cert-manager renewal, a new CA) applies to the next
/// connection without a restart. A rotation that cannot be loaded (half
/// written, mismatched key) is logged and the previous configuration stays
/// in use until a later check succeeds.
pub struct ReloadingServerTls {
    dir: PathBuf,
    client_auth: ClientAuth,
    alpn: Vec<Vec<u8>>,
    check_every: Duration,
    state: Mutex<State>,
}

struct State {
    material: Vec<Vec<u8>>,
    config: Arc<rustls::ServerConfig>,
    checked: Instant,
}

impl ReloadingServerTls {
    /// Load the directory once; fails when it is not usable, so a
    /// misconfiguration is caught at startup.
    ///
    /// # Errors
    /// [`TlsConfigError`] when a file is missing or the material is invalid.
    pub fn new(
        dir: &Path,
        client_auth: ClientAuth,
        alpn: &[&[u8]],
    ) -> Result<Self, TlsConfigError> {
        let alpn: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
        let material = read_material(dir, client_auth)?;
        let config = build_server_config(dir, &material, client_auth, &alpn)?;
        Ok(Self {
            dir: dir.to_owned(),
            client_auth,
            alpn,
            check_every: Duration::from_secs(5),
            state: Mutex::new(State {
                material,
                config: Arc::new(config),
                checked: Instant::now(),
            }),
        })
    }

    /// Check the files at most this often (default 5 s).
    #[must_use]
    pub fn with_check_interval(mut self, every: Duration) -> Self {
        self.check_every = every;
        self
    }

    /// The configuration for a new connection, reloaded first if the files
    /// changed since the last check.
    pub fn current(&self) -> Arc<rustls::ServerConfig> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.checked.elapsed() >= self.check_every {
            state.checked = Instant::now();
            match read_material(&self.dir, self.client_auth) {
                Ok(material) if material == state.material => {}
                Ok(material) => {
                    match build_server_config(&self.dir, &material, self.client_auth, &self.alpn) {
                        Ok(config) => {
                            tracing::info!(dir = %self.dir.display(), "TLS certificates reloaded");
                            state.config = Arc::new(config);
                            state.material = material;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "TLS certificates changed but cannot be loaded; keeping the previous ones")
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "TLS certificates unreadable; keeping the previous ones")
                }
            }
        }
        Arc::clone(&state.config)
    }
}

fn read_material(dir: &Path, client_auth: ClientAuth) -> Result<Vec<Vec<u8>>, TlsConfigError> {
    let mut material = vec![read(dir, "tls.crt")?, read(dir, "tls.key")?];
    if client_auth == ClientAuth::Required {
        material.push(read(dir, "ca.crt")?);
    }
    Ok(material)
}

// The workspace builds rustls with ring only; rustls 0.23.48 deprecates the
// ring provider (see routed-operator's main).
#[allow(deprecated)]
fn build_server_config(
    dir: &Path,
    material: &[Vec<u8>],
    client_auth: ClientAuth,
    alpn: &[Vec<u8>],
) -> Result<rustls::ServerConfig, TlsConfigError> {
    let invalid = |reason: String| TlsConfigError::Invalid {
        dir: dir.display().to_string(),
        reason,
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(e.to_string()))?;
    let certs = CertificateDer::pem_slice_iter(&material[0])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(format!("tls.crt: {e}")))?;
    if certs.is_empty() {
        return Err(invalid("tls.crt holds no certificate".to_owned()));
    }
    let key = PrivateKeyDer::from_pem_slice(&material[1])
        .map_err(|e| invalid(format!("tls.key: {e}")))?;
    let builder = match client_auth {
        ClientAuth::Required => {
            let mut roots = rustls::RootCertStore::empty();
            for ca in CertificateDer::pem_slice_iter(&material[2]) {
                let ca = ca.map_err(|e| invalid(format!("ca.crt: {e}")))?;
                roots.add(ca).map_err(|e| invalid(format!("ca.crt: {e}")))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|e| invalid(format!("ca.crt: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
        ClientAuth::None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(|e| invalid(format!("tls.crt / tls.key: {e}")))?;
    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}

/// Accept TCP connections on `listener` and complete the TLS handshake with
/// the configuration current at accept time, yielding the established
/// streams (for tonic's `serve_with_incoming`). Handshakes run concurrently
/// and time out after 10 s; failed ones are logged and dropped.
pub fn incoming(
    listener: TcpListener,
    tls: Arc<ReloadingServerTls>,
) -> impl Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> + Send + 'static {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        while !tx.is_closed() {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let acceptor = tokio_rustls::TlsAcceptor::from(tls.current());
            let tx = tx.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => {
                        let _ = tx.send(Ok(stream)).await;
                    }
                    Ok(Err(e)) => tracing::warn!(%peer, error = %e, "TLS handshake failed"),
                    Err(_) => tracing::warn!(%peer, "TLS handshake timed out"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}
