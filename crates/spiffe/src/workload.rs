// SPDX-License-Identifier: Apache-2.0
//! The SPIFFE Workload API client and the live identity it feeds.
//!
//! [`SpiffeSource`] holds the current X.509-SVID (as a ready TLS server
//! configuration) and the JWT bundles. Two background tasks follow the
//! Workload API's streams over a unix socket and swap new material in as it
//! arrives, so rotation needs no restart. A stream that breaks is retried with
//! backoff and the last good material stays in use: an SVID that expires while
//! the agent is down is refused by every peer, so that fails closed on its own.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tonic::transport::{Channel, Endpoint, Uri};

use crate::id::{SpiffeId, check_trust_domain};
use crate::jwt::JwtBundles;

/// Generated Workload API types and client (and server, for tests).
#[allow(missing_docs, clippy::pedantic)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/_.rs"));
}

use pb::spiffe_workload_api_client::SpiffeWorkloadApiClient;

/// Setting up SPIFFE failed.
#[derive(Debug, thiserror::Error)]
pub enum SpiffeError {
    /// The trust domain is not valid.
    #[error("invalid trust domain: {0}")]
    TrustDomain(String),
    /// A allowed SPIFFE ID is not valid or not in the trust domain.
    #[error("invalid allowed SPIFFE ID {id:?}: {reason}")]
    AllowedId {
        /// The offending text.
        id: String,
        /// What is wrong.
        reason: String,
    },
    /// No allowed IDs: an empty allowlist would let nobody in.
    #[error("at least one allowed SPIFFE ID is required")]
    NoAllowedIds,
    /// The Workload API did not deliver an X.509-SVID in time.
    #[error("no X.509-SVID from the Workload API at {socket} within {waited:?}")]
    NotReady {
        /// The socket.
        socket: String,
        /// How long we waited.
        waited: Duration,
    },
}

/// A delivered SVID could not be used.
#[derive(Debug, thiserror::Error)]
enum SvidError {
    #[error("response has no X.509-SVID")]
    Empty,
    #[error("SVID ID: {0}")]
    Id(String),
    #[error("SVID is for trust domain {0}, not the configured one")]
    WrongDomain(String),
    #[error("certificate data: {0}")]
    Cert(String),
    #[error("TLS configuration: {0}")]
    Tls(String),
}

/// The live SPIFFE identity of this router.
pub struct SpiffeSource {
    socket: PathBuf,
    trust_domain: String,
    tls: RwLock<Arc<rustls::ServerConfig>>,
    own_id: RwLock<Option<SpiffeId>>,
    jwt: RwLock<Arc<JwtBundles>>,
    ready: watch::Sender<bool>,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // The workspace builds rustls with ring only (see routed-artifact's ureq_tls).
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A configuration with no certificate: every handshake fails. The state
/// before the first SVID arrives.
fn deny_all() -> Arc<rustls::ServerConfig> {
    #[allow(clippy::expect_used)]
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
    Arc::new(cfg)
}

/// Split concatenated DER certificates.
fn split_der(mut data: &[u8]) -> Result<Vec<CertificateDer<'static>>, SvidError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (rest, _) = x509_parser::parse_x509_certificate(data)
            .map_err(|e| SvidError::Cert(e.to_string()))?;
        let used = data.len() - rest.len();
        out.push(CertificateDer::from(data[..used].to_vec()));
        data = rest;
    }
    Ok(out)
}

impl SpiffeSource {
    /// A source for `trust_domain` that will follow the agent at `socket`.
    /// Nothing is fetched until [`Self::spawn`].
    ///
    /// # Errors
    /// [`SpiffeError::TrustDomain`] for an invalid trust domain.
    pub fn new(socket: &Path, trust_domain: &str) -> Result<Arc<Self>, SpiffeError> {
        check_trust_domain(trust_domain).map_err(|e| SpiffeError::TrustDomain(e.to_string()))?;
        Ok(Arc::new(Self {
            socket: socket.to_owned(),
            trust_domain: trust_domain.to_owned(),
            tls: RwLock::new(deny_all()),
            own_id: RwLock::new(None),
            jwt: RwLock::new(Arc::new(JwtBundles::default())),
            ready: watch::channel(false).0,
        }))
    }

    /// The trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// This router's own SPIFFE ID, once an SVID has arrived.
    #[must_use]
    pub fn own_id(&self) -> Option<SpiffeId> {
        self.own_id
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The current JWT bundles.
    #[must_use]
    pub fn jwt_bundles(&self) -> Arc<JwtBundles> {
        Arc::clone(&self.jwt.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The TLS configuration for the next connection.
    #[must_use]
    pub fn current_tls(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.tls.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Start following the Workload API in the background.
    pub fn spawn(self: &Arc<Self>) {
        tokio::spawn(Arc::clone(self).follow_x509());
        tokio::spawn(Arc::clone(self).follow_jwt());
    }

    /// Wait for the first X.509-SVID.
    ///
    /// # Errors
    /// [`SpiffeError::NotReady`] after `timeout`: a router asked to use SPIFFE
    /// must not come up without an identity.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), SpiffeError> {
        let mut rx = self.ready.subscribe();
        let ok = tokio::time::timeout(timeout, rx.wait_for(|r| *r)).await;
        if matches!(ok, Ok(Ok(_))) {
            Ok(())
        } else {
            Err(SpiffeError::NotReady {
                socket: self.socket.display().to_string(),
                waited: timeout,
            })
        }
    }

    async fn channel(&self) -> Result<Channel, tonic::transport::Error> {
        let path = self.socket.clone();
        // The URI is a placeholder; the connector dials the unix socket.
        Endpoint::try_from("http://[::]:50051")?
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let path = path.clone();
                async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
            }))
            .await
    }

    fn request<T>(msg: T) -> tonic::Request<T> {
        let mut req = tonic::Request::new(msg);
        // The Workload API refuses requests without this header (SSRF guard).
        req.metadata_mut().insert(
            "workload.spiffe.io",
            tonic::metadata::MetadataValue::from_static("true"),
        );
        req
    }

    async fn follow_x509(self: Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let r: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
                let mut client = SpiffeWorkloadApiClient::new(self.channel().await?);
                let mut stream = client
                    .fetch_x509svid(Self::request(pb::X509svidRequest {}))
                    .await?
                    .into_inner();
                while let Some(resp) = stream.message().await? {
                    backoff = Duration::from_secs(1);
                    match self.apply_x509(&resp) {
                        Ok(id) => tracing::info!(spiffe_id = %id, "X.509-SVID updated"),
                        Err(e) => tracing::warn!(error = %e, "X.509-SVID update refused; keeping the previous one"),
                    }
                }
                Ok(())
            }
            .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "Workload API X.509 stream failed; retrying");
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn follow_jwt(self: Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let r: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
                let mut client = SpiffeWorkloadApiClient::new(self.channel().await?);
                let mut stream = client
                    .fetch_jwt_bundles(Self::request(pb::JwtBundlesRequest {}))
                    .await?
                    .into_inner();
                while let Some(resp) = stream.message().await? {
                    backoff = Duration::from_secs(1);
                    let bundles = JwtBundles::from_jwks(
                        resp.bundles
                            .iter()
                            .map(|(td, doc)| (td.as_str(), doc.as_slice())),
                    );
                    tracing::info!(
                        has_keys = bundles.has_keys(&self.trust_domain),
                        "JWT bundles updated"
                    );
                    *self.jwt.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(bundles);
                }
                Ok(())
            }
            .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "Workload API JWT stream failed; retrying");
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    fn apply_x509(&self, resp: &pb::X509svidResponse) -> Result<SpiffeId, SvidError> {
        let svid = resp.svids.first().ok_or(SvidError::Empty)?;
        let id = SpiffeId::parse(&svid.spiffe_id).map_err(|e| SvidError::Id(e.to_string()))?;
        if id.trust_domain() != self.trust_domain {
            return Err(SvidError::WrongDomain(id.trust_domain().to_owned()));
        }
        let chain = split_der(&svid.x509_svid)?;
        if chain.is_empty() {
            return Err(SvidError::Cert("empty certificate chain".into()));
        }
        let roots = split_der(&svid.bundle)?;
        let key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(svid.x509_svid_key.clone()).into();
        let config = build_server_config(chain, key, roots)?;
        *self.tls.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
        *self.own_id.write().unwrap_or_else(PoisonError::into_inner) = Some(id.clone());
        self.ready.send_replace(true);
        Ok(id)
    }

    /// The SPIFFE ID in a verified client certificate (DER), or `None`.
    ///
    /// The chain was already verified against this trust domain's bundle by
    /// the handshake. This takes the single URI SAN, requires it to be a
    /// valid SPIFFE ID of the trust domain, and refuses CA certificates.
    #[must_use]
    pub fn peer_id_from_cert(&self, leaf_der: &[u8]) -> Option<SpiffeId> {
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
        let mut uris = Vec::new();
        for ext in cert.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => {
                    for n in &san.general_names {
                        if let GeneralName::URI(u) = n {
                            uris.push(*u);
                        }
                    }
                }
                ParsedExtension::BasicConstraints(bc) if bc.ca => return None,
                _ => {}
            }
        }
        let [uri] = uris.as_slice() else { return None };
        let id = SpiffeId::parse(uri).ok()?;
        (id.trust_domain() == self.trust_domain).then_some(id)
    }
}

fn build_server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: Vec<CertificateDer<'static>>,
) -> Result<rustls::ServerConfig, SvidError> {
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store
            .add(r)
            .map_err(|e| SvidError::Tls(format!("bundle: {e}")))?;
    }
    if store.is_empty() {
        return Err(SvidError::Tls("empty trust bundle".into()));
    }
    // A client certificate is optional (probes and JWT-SVID callers have
    // none), but one that is presented must chain to the bundle.
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider())
            .allow_unauthenticated()
            .build()
            .map_err(|e| SvidError::Tls(e.to_string()))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| SvidError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| SvidError::Tls(e.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

impl routed_ingress_inline::PeerTls for SpiffeSource {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        self.current_tls()
    }
    fn peer_id(&self, leaf_der: &[u8]) -> Option<String> {
        self.peer_id_from_cert(leaf_der).map(|i| i.to_string())
    }
}
