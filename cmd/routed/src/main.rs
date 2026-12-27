// SPDX-License-Identifier: Apache-2.0
//! `routed`: the semantic router service.

mod cli;
mod snapshot_source;

use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use cli::{Cli, Command, Mode};
use routed_ingress_inline::{AppState, Config};
use routed_snapshot::SnapshotHolder;
use routed_telemetry::{Telemetry, TelemetryConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            routed_telemetry::init_tracing();
            println!("{}", routed_version::long("routed"));
            Ok(())
        }
        Command::Serve(args) => serve(*args).await,
    }
}

async fn serve(args: cli::ServeArgs) -> anyhow::Result<()> {
    if args.log_prompt_hashes && args.prompt_hash_salt.trim().is_empty() {
        anyhow::bail!(
            "--log-prompt-hashes requires a non-empty --prompt-hash-salt (ROUTED_PROMPT_HASH_SALT)"
        );
    }
    let telemetry = Arc::new(Telemetry::init(TelemetryConfig {
        otlp_endpoint: args.otlp_endpoint.clone(),
        service_name: "routed".into(),
        prompt_hashes: args.log_prompt_hashes,
        prompt_hash_salt: args.prompt_hash_salt.clone(),
    })?);
    tracing::info!(mode = args.mode.as_str(), http = %args.http_addr, extproc = %args.extproc_addr, version = routed_version::VERSION, "routed serve");

    let holder = Arc::new(SnapshotHolder::new());
    if args.resources.is_empty() && args.snapshot_addr.is_none() && args.snapshot_path.is_none() {
        anyhow::bail!(
            "no snapshot source: pass one of --snapshot-addr, --snapshot-path or --resources"
        );
    }
    let mut classifier_timeout = Duration::from_millis(25);
    if let Some(addr) = args.snapshot_addr.clone() {
        let tls = match &args.snapshot_tls_dir {
            Some(dir) => {
                let tls = snapshot_source::ClientTls {
                    dir: dir.clone(),
                    domain: args.snapshot_tls_domain.clone(),
                };
                // Fail fast on a missing directory; later reads happen on
                // every reconnect so rotated certificates apply (ADR-0026).
                tls.load()?;
                tracing::info!(dir = %dir.display(), "snapshot gRPC uses mutual TLS; certificates are re-read on every reconnect");
                Some(tls)
            }
            None => None,
        };
        tracing::info!(addr = %addr, "snapshot source: operator gRPC");
        let source = snapshot_source::GrpcSource::new(addr, tls);
        tokio::spawn(source.watch(Arc::clone(&holder)));
        // Wait briefly for the first snapshot so the classifier is built from
        // the distributed RouterProfile instead of defaults. /readyz stays 503
        // until a snapshot arrives either way; this only closes the window in
        // which a late snapshot would leave defaults in place until restart.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while holder.load().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if let Some(s) = holder.load() {
            if let Some(p) = s
                .core
                .profiles
                .get("default")
                .or_else(|| s.core.profiles.values().next())
            {
                classifier_timeout = Duration::from_millis(p.classifier_timeout_ms);
            }
        } else {
            tracing::warn!(
                "no snapshot from the operator after 30s; classifier uses defaults until restart"
            );
        }
    } else if let Some(path) = args.snapshot_path.clone() {
        tracing::info!(path = %path.display(), "snapshot source: compiled file");
        let source = snapshot_source::CompiledFileSource::new(path);
        // The file may not exist yet: the operator publishes the fallback
        // ConfigMap only after its first successful compile, and the chart
        // mounts it as an optional volume. With polling enabled the watcher
        // picks it up when it appears; /readyz stays 503 until then.
        match source.load() {
            Ok(snapshot) => {
                if let Some(p) = snapshot
                    .core
                    .profiles
                    .get("default")
                    .or_else(|| snapshot.core.profiles.values().next())
                {
                    classifier_timeout = Duration::from_millis(p.classifier_timeout_ms);
                }
                tracing::info!(hash = %snapshot.hash, tiers = snapshot.core.tiers.len(), policies = snapshot.core.policies.len(), "snapshot loaded from compiled file");
                holder.store(snapshot);
            }
            Err(e) if args.snapshot_path_poll_secs > 0 => {
                tracing::warn!(error = %e, "compiled snapshot not readable yet; polling until it appears");
            }
            Err(e) => return Err(e),
        }
        if args.snapshot_path_poll_secs > 0 {
            let h = Arc::clone(&holder);
            tokio::spawn(source.watch(h, Duration::from_secs(args.snapshot_path_poll_secs)));
        }
    } else {
        tracing::info!(resources = ?args.resources, "snapshot source: local resource files");
        let source = snapshot_source::FileSource::new(args.resources.clone());
        let snapshot = source.load()?;
        if let Some(p) = snapshot
            .core
            .profiles
            .get("default")
            .or_else(|| snapshot.core.profiles.values().next())
        {
            classifier_timeout = Duration::from_millis(p.classifier_timeout_ms);
        }
        tracing::info!(hash = %snapshot.hash, tiers = snapshot.core.tiers.len(), policies = snapshot.core.policies.len(), "snapshot loaded from files");
        holder.store(snapshot);
        if args.resources_poll_secs > 0 {
            let h = Arc::clone(&holder);
            tokio::spawn(source.watch(h, Duration::from_secs(args.resources_poll_secs)));
        }
    }

    let profile = holder.load().and_then(|s| {
        s.core
            .profiles
            .get("default")
            .or_else(|| s.core.profiles.values().next())
            .cloned()
    });
    let classifier: Arc<dyn routed_classify::Classifier> =
        Arc::from(routed_classify::from_profile(profile.as_ref())?);
    tracing::info!(
        classifier = classifier.name(),
        timeout_ms = u64::try_from(classifier_timeout.as_millis()).unwrap_or(u64::MAX),
        "classifier ready"
    );
    // Fail safe: a configured learned router that cannot load stops startup
    // rather than silently routing on priors (ADR-0018).
    let predictor = routed_classify::predictor_from_profile(profile.as_ref())?;
    if predictor.is_some() {
        tracing::info!("learned router predictor ready");
    }
    let feedback_sink: Option<Arc<dyn routed_feedback::FeedbackSink>> = match &args.feedback_dir {
        Some(dir) => {
            let rotation = routed_feedback::Rotation {
                max_bytes: args.feedback_rotate_bytes,
                max_age: (args.feedback_rotate_secs > 0)
                    .then(|| std::time::Duration::from_secs(args.feedback_rotate_secs)),
                keep: args.feedback_keep,
            };
            let sink = routed_feedback::JsonlSink::spawn_with_rotation(dir, rotation)?;
            tracing::info!(
                dir = %dir.display(),
                rotate_bytes = rotation.max_bytes,
                rotate_secs = args.feedback_rotate_secs,
                keep = rotation.keep,
                rotation = rotation.enabled(),
                "feedback persistence enabled"
            );
            Some(Arc::new(sink))
        }
        None => None,
    };
    let roots = auth_roots(&args)?;
    let run_tokens = run_token_authenticator(&args, &roots)?;
    let upstream_authorization = upstream_authorization(&args)?;
    let pdp = pdp_client(&args, run_tokens.is_some(), &roots)?;
    // Refuse rather than start with a setting that silently does nothing.
    anyhow::ensure!(
        args.mode != Mode::Extproc || upstream_authorization.is_none(),
        "--upstream-authorization-file applies to --mode inline only"
    );
    let spiffe = spiffe_identity(&args).await?;
    let finish_state = move |mut state: AppState| {
        if let Some(p) = pdp {
            state = state.with_pdp(p);
        }
        if let Some(a) = run_tokens {
            state = state.with_forward_authenticator(a);
        }
        if let Some(v) = upstream_authorization {
            state = state.with_upstream_authorization(v);
        }
        if let Some(p) = predictor {
            state = state.with_predictor(p);
        }
        if let Some(s) = feedback_sink {
            state = state.with_feedback(s);
        }
        state
    };

    match args.mode {
        Mode::Inline => {
            let upstream = args
                .upstream
                .clone()
                .ok_or_else(|| anyhow::anyhow!("--upstream is required in inline mode"))?;
            let config = Config {
                upstream,
                max_body_bytes: args.max_body_bytes,
                classify_timeout: classifier_timeout,
                classify_concurrency: args.classify_concurrency,
                stream_idle_timeout: Duration::from_secs(args.stream_idle_secs),
                passthrough_all: args.passthrough_all,
                ..Config::default()
            };
            let mut state = finish_state(AppState::new(
                Arc::clone(&holder),
                classifier,
                Arc::clone(&telemetry),
                config,
            )?);
            let addr: std::net::SocketAddr = args.http_addr.parse()?;
            if let Some((source, auth)) = spiffe {
                state = state.with_peer_authenticator(auth);
                routed_ingress_inline::serve_tls(addr, Arc::new(state), source, shutdown_signal())
                    .await?;
            } else {
                routed_ingress_inline::serve(addr, Arc::new(state), shutdown_signal()).await?;
            }
        }
        Mode::Extproc => {
            // The upstream client exists but is never contacted: ext_proc
            // mutates in place and Envoy forwards. The HTTP port serves the
            // decision / feedback / health / metrics APIs only.
            let config = Config {
                upstream: args
                    .upstream
                    .clone()
                    .unwrap_or_else(|| "http://127.0.0.1:9".to_owned()),
                max_body_bytes: args.max_body_bytes,
                classify_timeout: classifier_timeout,
                classify_concurrency: args.classify_concurrency,
                stream_idle_timeout: Duration::from_secs(args.stream_idle_secs),
                passthrough_all: args.passthrough_all,
                ..Config::default()
            };
            let state = Arc::new(finish_state(AppState::new(
                Arc::clone(&holder),
                classifier,
                Arc::clone(&telemetry),
                config,
            )?));
            let http_addr: std::net::SocketAddr = args.http_addr.parse()?;
            let grpc_addr: std::net::SocketAddr = args.extproc_addr.parse()?;
            let http_listener = tokio::net::TcpListener::bind(http_addr).await?;
            tracing::info!(%http_addr, "api listening");
            let api = axum::serve(
                http_listener,
                routed_ingress_inline::api_router(Arc::clone(&state)),
            )
            .with_graceful_shutdown(shutdown_signal());
            let extproc = routed_ingress_extproc::serve(grpc_addr, state, shutdown_signal());
            tokio::select! {
                r = api => r?,
                r = extproc => r?,
            }
        }
    }
    telemetry.shutdown();
    Ok(())
}

/// The roots the key-set and PDP clients trust: `--auth-ca-file`, or the
/// built-in Mozilla roots.
fn auth_roots(args: &cli::ServeArgs) -> anyhow::Result<routed_authn::TrustRoots> {
    let Some(path) = &args.auth_ca_file else {
        return Ok(routed_authn::TrustRoots::builtin());
    };
    anyhow::ensure!(
        args.run_token_keys_url.is_some() || args.pdp_url.is_some(),
        "--auth-ca-file needs --run-token-keys-url or --pdp-url"
    );
    let roots = routed_authn::TrustRoots::from_pem_file(path)
        .map_err(|e| anyhow::anyhow!("--auth-ca-file: {e}"))?;
    tracing::info!(
        path = %path.display(),
        certificates = roots.custom_len().unwrap_or(0),
        "the key set and the PDP are checked against these CA certificates"
    );
    Ok(roots)
}

/// The Run-token authenticator, when key sources are configured (ADR-0028).
/// Startup fails if the keys cannot be read: a router asked to verify tokens
/// must not come up unable to.
fn run_token_authenticator(
    args: &cli::ServeArgs,
    roots: &routed_authn::TrustRoots,
) -> anyhow::Result<Option<Arc<dyn routed_ingress_inline::authn::Authenticator>>> {
    use routed_authn::{KeySources, KeyStore, RunTokenVerifier};
    if args.run_token_keys_file.is_none() && args.run_token_keys_url.is_none() {
        anyhow::ensure!(
            args.run_token_hive.is_none(),
            "--run-token-hive needs --run-token-keys-file or --run-token-keys-url"
        );
        return Ok(None);
    }
    anyhow::ensure!(
        args.mode != Mode::Extproc,
        "run-token authentication applies to --mode inline only; in extproc mode authenticate at Envoy"
    );
    let store = KeyStore::load(KeySources {
        file: args.run_token_keys_file.clone(),
        url: args.run_token_keys_url.clone(),
        roots: roots.clone(),
    })
    .map_err(|e| anyhow::anyhow!("run-token keys: {e}"))?;
    tracing::info!(
        keys = store.current().len(),
        hive = args.run_token_hive.as_deref().unwrap_or("any"),
        refresh_secs = args.run_token_keys_refresh_secs,
        "forwarding path requires a hiveD run token"
    );
    if args.run_token_keys_refresh_secs > 0 {
        tokio::spawn(Arc::clone(&store).run_refresher(
            Duration::from_secs(args.run_token_keys_refresh_secs),
            Duration::from_secs(15),
        ));
    }
    let verifier = RunTokenVerifier::new(store, args.run_token_hive.clone());
    Ok(Some(
        routed_ingress_inline::authn::RunTokenAuthenticator::new(verifier),
    ))
}

/// The PDP client, when `--pdp-url` is set (ADR-0030).
fn pdp_client(
    args: &cli::ServeArgs,
    run_tokens: bool,
    roots: &routed_authn::TrustRoots,
) -> anyhow::Result<Option<Arc<routed_authn::pdp::PdpClient>>> {
    let Some(url) = &args.pdp_url else {
        anyhow::ensure!(
            args.pdp_credential_file.is_none(),
            "--pdp-credential-file needs --pdp-url"
        );
        return Ok(None);
    };
    // The PDP is asked about a verified Run; without Run tokens every request
    // would be denied, so refuse to start instead.
    anyhow::ensure!(
        run_tokens,
        "--pdp-url needs run-token authentication (--run-token-keys-url or --run-token-keys-file)"
    );
    anyhow::ensure!(
        args.mode != Mode::Extproc,
        "--pdp-url applies to --mode inline only"
    );
    let credential = match &args.pdp_credential_file {
        Some(path) => {
            let c = std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
            let c = c.trim().to_owned();
            anyhow::ensure!(!c.is_empty(), "{} is empty", path.display());
            Some(c)
        }
        None => None,
    };
    let client = routed_authn::pdp::PdpClient::new(routed_authn::pdp::PdpConfig {
        base_url: url.clone(),
        timeout: Duration::from_millis(args.pdp_timeout_ms.max(1)),
        cache_ttl: Duration::from_secs(args.pdp_cache_secs),
        credential,
        roots: roots.clone(),
    })
    .map_err(|e| anyhow::anyhow!("--pdp-url: {e}"))?;
    tracing::info!(
        timeout_ms = args.pdp_timeout_ms,
        cache_secs = args.pdp_cache_secs,
        "central PDP narrows model tiers per run"
    );
    Ok(Some(Arc::new(client)))
}

/// `Authorization: Bearer <key>` for the upstream gateway, from a file.
fn upstream_authorization(
    args: &cli::ServeArgs,
) -> anyhow::Result<Option<axum::http::HeaderValue>> {
    let Some(path) = &args.upstream_authorization_file else {
        return Ok(None);
    };
    let key = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    let key = key.trim();
    anyhow::ensure!(!key.is_empty(), "{} is empty", path.display());
    // The error must not echo the key.
    let value = axum::http::HeaderValue::from_str(&format!("Bearer {key}"))
        .map_err(|_| anyhow::anyhow!("{} does not hold a valid header value", path.display()))?;
    Ok(Some(value))
}

/// SPIFFE identity and authenticator, when configured (ADR-0029). Startup
/// fails if the allowlist is empty or no SVID arrives: a router asked to use
/// SPIFFE must not serve without it.
async fn spiffe_identity(
    args: &cli::ServeArgs,
) -> anyhow::Result<
    Option<(
        Arc<routed_spiffe::SpiffeSource>,
        Arc<routed_spiffe::SpiffeAuthenticator>,
    )>,
> {
    let configured = args.spiffe_socket.is_some()
        || args.spiffe_trust_domain.is_some()
        || !args.spiffe_allowed_ids.is_empty();
    if !configured {
        return Ok(None);
    }
    let (Some(socket), Some(td)) = (&args.spiffe_socket, &args.spiffe_trust_domain) else {
        anyhow::bail!("--spiffe-socket and --spiffe-trust-domain go together");
    };
    anyhow::ensure!(
        args.mode == Mode::Inline,
        "SPIFFE applies to --mode inline only; in extproc mode authenticate at Envoy"
    );
    let path = socket.strip_prefix("unix://").unwrap_or(socket);
    let source = routed_spiffe::SpiffeSource::new(std::path::Path::new(path), td)?;
    let auth =
        routed_spiffe::SpiffeAuthenticator::new(Arc::clone(&source), &args.spiffe_allowed_ids)?;
    source.spawn();
    source
        .wait_ready(Duration::from_secs(args.spiffe_ready_timeout_secs))
        .await?;
    tracing::info!(
        trust_domain = %td,
        own_id = %source.own_id().map(|i| i.to_string()).unwrap_or_default(),
        allowed = args.spiffe_allowed_ids.len(),
        "SPIFFE workload identity enabled (mTLS)"
    );
    Ok(Some((source, auth)))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
