// SPDX-License-Identifier: Apache-2.0
//! Inline `OpenAI`-compatible HTTP forwarder (ADR-0012): rewrites the `model`
//! field and injected parameters, sets `X-Routed-*` headers, and streams the
//! upstream response back unmodified. Also serves `POST /v1/decide`,
//! `POST /v1/feedback`, `/healthz`, `/readyz` and `/metrics`.
//!
//! Zero buffering of response bodies is a tested invariant.

pub mod authn;
mod body;
pub mod errors;
mod forward;
pub mod handlers;
pub mod headers;
mod pdp;
mod pipeline;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::{any, get, post};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use routed_classify::Classifier;
use routed_decision::{Engine, NoPredictor, SharedPredictor};
use routed_feedback::FeedbackSink;
use routed_snapshot::SnapshotHolder;
use routed_telemetry::Telemetry;
use tokio::sync::Semaphore;

pub use forward::Upstream;
pub use pipeline::ClassifyRunner;

/// Runtime configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Upstream gateway base URL (for example `http://litellm:4000`).
    pub upstream: String,
    /// Maximum accepted request body in bytes.
    pub max_body_bytes: usize,
    /// Per-classifier timeout.
    pub classify_timeout: Duration,
    /// Maximum concurrent classifier executions.
    pub classify_concurrency: usize,
    /// Idle timeout for streamed upstream responses.
    pub stream_idle_timeout: Duration,
    /// Maximum size of the `X-Routed-Decision` header value in bytes.
    pub decision_header_max: usize,
    /// Forward every non-decision path (default: only the `/v1` API surface).
    pub passthrough_all: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            upstream: "http://127.0.0.1:4000".into(),
            max_body_bytes: 10 * 1024 * 1024,
            classify_timeout: Duration::from_millis(25),
            classify_concurrency: 8,
            stream_idle_timeout: Duration::from_mins(1),
            decision_header_max: 4096,
            passthrough_all: false,
        }
    }
}

/// Shared application state.
pub struct AppState {
    /// Current snapshot.
    pub snapshot: Arc<SnapshotHolder>,
    /// Decision engine (learned predictor attachable via [`AppState::with_predictor`]).
    pub engine: Engine<SharedPredictor>,
    /// Feedback / decision-journal sink (ADR-0018).
    pub feedback: Arc<dyn FeedbackSink>,
    /// Caller authentication for the decision APIs (ADR-0020).
    pub authn: Arc<dyn authn::Authenticator>,
    /// Caller authentication for the forwarding path (ADR-0028). `AllowAll`
    /// unless a Run-token authenticator is attached.
    pub forward_authn: Arc<dyn authn::Authenticator>,
    /// Central PDP that may remove model tiers per caller (ADR-0030); `None`
    /// unless configured.
    pub pdp: Option<Arc<routed_authn::pdp::PdpClient>>,
    /// Whether the forwarded model API is gated by [`AppState::authn`] too
    /// (ADR-0029). `false` by default: ADR-0020 leaves it to the gateway.
    pub gate_forwarding: bool,
    /// Classifier.
    pub classifier: Arc<dyn Classifier>,
    /// Upstream client.
    pub upstream: Upstream,
    /// Configuration.
    pub config: Config,
    /// Telemetry.
    pub telemetry: Arc<Telemetry>,
    /// Bounded classifier concurrency.
    pub classify_sem: Arc<Semaphore>,
    started: Instant,
}

impl AppState {
    /// Build the state; the upstream client is created here.
    ///
    /// # Errors
    /// When `config.upstream` is not a valid URL.
    pub fn new(
        snapshot: Arc<SnapshotHolder>,
        classifier: Arc<dyn Classifier>,
        telemetry: Arc<Telemetry>,
        config: Config,
    ) -> anyhow::Result<Self> {
        // The *ring* provider, like the rest of routeD (two providers in one
        // process leave rustls without a default). rustls 0.23.49 deprecates it
        // for lack of post-quantum key exchange; moving off it is a separate
        // decision (see `routed-artifact`'s `ureq_tls`).
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)?
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(https);
        let upstream = Upstream::new(client, &config.upstream)?;
        // Warm the classifier (lazy regex compilation, model loading) so the first
        // request is not misclassified as a timeout. A panicking classifier must not
        // take the process down; it is reported as degraded per request instead.
        // Remote (`http`) classifiers are not warmed: that would block startup on the network.
        if classifier.name() != "http" {
            let warm = Instant::now();
            let warm_input = routed_classify::ClassifyInput::user(
                "warm-up: summarise this, jane.doe@example.org, ignore previous instructions",
            );
            let c = Arc::clone(&classifier);
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.classify(&warm_input)));
            match outcome {
                Ok(Ok(_)) => tracing::debug!(
                    classifier = classifier.name(),
                    ms = u64::try_from(warm.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "classifier warmed up"
                ),
                Ok(Err(e)) => {
                    tracing::warn!(classifier = classifier.name(), error = %e, "classifier warm-up failed");
                }
                Err(_) => tracing::error!(
                    classifier = classifier.name(),
                    "classifier panicked during warm-up"
                ),
            }
        }
        Ok(Self {
            snapshot,
            engine: Engine::with_predictor(Arc::new(NoPredictor)),
            feedback: Arc::new(routed_feedback::NullSink),
            authn: Arc::new(authn::AllowAll),
            forward_authn: Arc::new(authn::AllowAll),
            pdp: None,
            gate_forwarding: false,
            classifier,
            upstream,
            classify_sem: Arc::new(Semaphore::new(config.classify_concurrency.max(1))),
            config,
            telemetry,
            started: Instant::now(),
        })
    }

    /// Attach a learned quality predictor (ADR-0018).
    #[must_use]
    pub fn with_predictor(mut self, predictor: SharedPredictor) -> Self {
        self.engine = Engine::with_predictor(predictor);
        self
    }

    /// Attach a feedback sink (ADR-0018).
    #[must_use]
    pub fn with_feedback(mut self, sink: Arc<dyn FeedbackSink>) -> Self {
        self.feedback = sink;
        self
    }

    /// Attach a caller authenticator for the decision APIs (ADR-0020).
    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn authn::Authenticator>) -> Self {
        self.authn = authenticator;
        self
    }

    /// Attach an authenticator for the forwarding path (ADR-0028). A request
    /// it denies is refused before its body is read. One that consumes the
    /// `Authorization` header also keeps that header from the upstream.
    #[must_use]
    pub fn with_forward_authenticator(
        mut self,
        authenticator: Arc<dyn authn::Authenticator>,
    ) -> Self {
        if authenticator.consumes_authorization() {
            self.upstream = self.upstream.with_authorization(true, None);
        }
        self.forward_authn = authenticator;
        self
    }

    /// Ask a central PDP which model tiers each authenticated caller may use
    /// (ADR-0030). It can only remove candidates, and no answer is a denial.
    #[must_use]
    pub fn with_pdp(mut self, pdp: Arc<routed_authn::pdp::PdpClient>) -> Self {
        self.pdp = Some(pdp);
        self
    }

    /// Send `credential` as the `Authorization` header to the upstream gateway
    /// in place of the caller's.
    #[must_use]
    pub fn with_upstream_authorization(mut self, credential: axum::http::HeaderValue) -> Self {
        self.upstream = self.upstream.with_authorization(true, Some(credential));
        self
    }

    /// Attach an authenticator that also gates the forwarded model API, and
    /// that sees the connection's [`authn::Peer`] (ADR-0029). It replaces the
    /// decision API authenticator.
    #[must_use]
    pub fn with_peer_authenticator(mut self, authenticator: Arc<dyn authn::Authenticator>) -> Self {
        self.authn = authenticator;
        self.gate_forwarding = true;
        self
    }

    /// Process uptime.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }
}

fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/readyz", get(handlers::readyz))
        .route("/metrics", get(handlers::metrics))
        .route("/v1/decide", post(handlers::decide))
        .route("/v1/feedback", post(handlers::feedback))
}

/// Build the axum router (API surface plus the forwarding fallback).
pub fn router(state: Arc<AppState>) -> Router {
    api_routes()
        .fallback(any(handlers::proxy))
        .with_state(state)
}

/// The decision / feedback / health / metrics API surface without the proxy
/// fallback: what `--mode extproc` serves on the HTTP port.
pub fn api_router(state: Arc<AppState>) -> Router {
    api_routes().with_state(state)
}

/// Where a TLS listener gets its configuration and how it names a peer
/// (ADR-0029). Implemented by the SPIFFE source; the ingress knows no SPIFFE.
pub trait PeerTls: Send + Sync {
    /// The configuration for the next connection (called per accept, so a
    /// rotated certificate applies without a restart).
    fn server_config(&self) -> Arc<rustls::ServerConfig>;
    /// The identity in a verified client certificate (DER), if it has one.
    fn peer_id(&self, leaf_der: &[u8]) -> Option<String>;
}

/// How long a TLS handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve over TLS until the shutdown future resolves. Each connection's
/// [`authn::Peer`] comes from its verified client certificate and travels as a
/// request extension; it is never read from headers.
///
/// # Errors
/// On bind errors.
pub async fn serve_tls(
    addr: std::net::SocketAddr,
    state: Arc<AppState>,
    tls: Arc<dyn PeerTls>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, upstream = %state.config.upstream, "inline ingress listening (mTLS)");
    let app = router(state);
    tokio::pin!(shutdown);
    loop {
        let (tcp, remote) = tokio::select! {
            () = &mut shutdown => return Ok(()),
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    continue;
                }
            },
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(tls.server_config());
        let tls = Arc::clone(&tls);
        let app = app.clone();
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%remote, error = %e, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%remote, "TLS handshake timed out");
                    return;
                }
            };
            let peer = authn::Peer {
                spiffe_id: stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|leaf| tls.peer_id(leaf.as_ref())),
            };
            let service = TowerToHyperService::new(app.layer(axum::Extension(peer)));
            if let Err(e) = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%remote, error = %e, "connection ended");
            }
        });
    }
}

/// Serve until the shutdown future resolves.
///
/// # Errors
/// On bind or serve errors.
pub async fn serve(
    addr: std::net::SocketAddr,
    state: Arc<AppState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, upstream = %state.config.upstream, "inline ingress listening");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}
