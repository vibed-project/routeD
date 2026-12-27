// SPDX-License-Identifier: Apache-2.0
//! Command-line interface for the `routed` service.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// routeD semantic router service.
#[derive(Parser, Debug)]
#[command(name = "routed", version = routed_version::VERSION, about)]
pub struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the router service.
    Serve(Box<ServeArgs>),
    /// Print version and build metadata.
    Version,
}

/// Arguments for `routed serve`.
#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Ingress mode: inline OpenAI-compatible forwarder, or Envoy `ext_proc` gRPC server.
    #[arg(long, value_enum, env = "ROUTED_MODE")]
    pub mode: Mode,
    /// HTTP listen address: inline ingress (inline mode), decision and feedback APIs,
    /// health and metrics (both modes).
    #[arg(long, env = "ROUTED_HTTP_ADDR", default_value = "0.0.0.0:8080")]
    pub http_addr: String,
    /// gRPC listen address for the Envoy external processor (extproc mode only).
    #[arg(long, env = "ROUTED_EXTPROC_ADDR", default_value = "0.0.0.0:9002")]
    pub extproc_addr: String,
    /// Upstream gateway URL (inline mode).
    #[arg(long, env = "ROUTED_UPSTREAM")]
    pub upstream: Option<String>,
    /// Resource files or directories (`ModelTier`, `DataClass`, `RoutingPolicy`, `RouterProfile`)
    /// compiled into the snapshot at startup and re-read when they change.
    #[arg(long, env = "ROUTED_RESOURCES", value_delimiter = ',')]
    pub resources: Vec<PathBuf>,
    /// Seconds between checks of the resource files for changes (0 disables).
    #[arg(long, env = "ROUTED_RESOURCES_POLL_SECS", default_value_t = 5)]
    pub resources_poll_secs: u64,
    /// Operator `SnapshotService` gRPC address (ADR-0014); falls back to
    /// `--snapshot-path` when unset.
    #[arg(long, env = "ROUTED_SNAPSHOT_ADDR")]
    pub snapshot_addr: Option<String>,
    /// Directory with `tls.crt`/`tls.key`/`ca.crt` enabling mutual TLS to
    /// the operator's `SnapshotService` (ADR-0021). Unset dials plain TCP.
    #[arg(long, env = "ROUTED_SNAPSHOT_TLS_DIR")]
    pub snapshot_tls_dir: Option<PathBuf>,
    /// Server name checked against the operator certificate when it differs
    /// from the dial address.
    #[arg(long, env = "ROUTED_SNAPSHOT_TLS_DOMAIN")]
    pub snapshot_tls_domain: Option<String>,
    /// Path to a compiled snapshot JSON file (the operator's fallback
    /// `ConfigMap`, mounted as a volume; ADR-0014). Used when
    /// `--snapshot-addr` is unset; takes precedence over `--resources`.
    #[arg(long, env = "ROUTED_SNAPSHOT_PATH")]
    pub snapshot_path: Option<PathBuf>,
    /// Seconds between checks of `--snapshot-path` for changes.
    #[arg(long, env = "ROUTED_SNAPSHOT_PATH_POLL_SECS", default_value_t = 5)]
    pub snapshot_path_poll_secs: u64,
    /// Directory for the decision journal and feedback JSONL streams
    /// (ADR-0018); unset disables persistence.
    #[arg(long, env = "ROUTED_FEEDBACK_DIR")]
    pub feedback_dir: Option<PathBuf>,
    /// Rotate a feedback journal file before it would exceed this many bytes
    /// (ADR-0025); 0 disables size-based rotation.
    #[arg(long, env = "ROUTED_FEEDBACK_ROTATE_BYTES", default_value_t = 0)]
    pub feedback_rotate_bytes: u64,
    /// Rotate a non-empty feedback journal file after this many seconds;
    /// 0 disables age-based rotation.
    #[arg(long, env = "ROUTED_FEEDBACK_ROTATE_SECS", default_value_t = 0)]
    pub feedback_rotate_secs: u64,
    /// Rotated files kept per feedback journal stream (`<name>.1` newest).
    #[arg(long, env = "ROUTED_FEEDBACK_KEEP", default_value_t = 5,
          value_parser = clap::value_parser!(u32).range(1..))]
    pub feedback_keep: u32,
    /// Maximum request body size in bytes.
    #[arg(long, env = "ROUTED_MAX_BODY_BYTES", default_value_t = 10 * 1024 * 1024)]
    pub max_body_bytes: usize,
    /// Idle timeout for streamed upstream responses, in seconds.
    #[arg(long, env = "ROUTED_STREAM_IDLE_SECS", default_value_t = 60)]
    pub stream_idle_secs: u64,
    /// Maximum concurrent classifier executions.
    #[arg(long, env = "ROUTED_CLASSIFY_CONCURRENCY", default_value_t = 8)]
    pub classify_concurrency: usize,
    /// OTLP gRPC endpoint for trace export (also `OTEL_EXPORTER_OTLP_ENDPOINT`).
    #[arg(long, env = "OTEL_EXPORTER_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,
    /// Record salted prompt hashes on decisions (never prompt text).
    #[arg(long, env = "ROUTED_LOG_PROMPT_HASHES", default_value_t = false)]
    pub log_prompt_hashes: bool,
    /// Forward every non-decision path to the upstream (default: only /v1/*).
    #[arg(long, env = "ROUTED_PASSTHROUGH_ALL", default_value_t = false)]
    pub passthrough_all: bool,
    /// Require a hiveD Run token on the forwarding path, verified offline
    /// against the public keys in this file (one hex key per line, or the
    /// Keeper's `hived-keys.json`). Re-read on the refresh interval. Off unless
    /// this or `--run-token-keys-url` is set (ADR-0028).
    #[arg(long, env = "ROUTED_RUN_TOKEN_KEYS_FILE")]
    pub run_token_keys_file: Option<std::path::PathBuf>,
    /// Fetch the Keeper's public keys from this URL
    /// (`https://<keeper>/.well-known/hived-keys.json`) and require a Run token.
    #[arg(long, env = "ROUTED_RUN_TOKEN_KEYS_URL")]
    pub run_token_keys_url: Option<String>,
    /// Accept Run tokens of this hive only.
    #[arg(long, env = "ROUTED_RUN_TOKEN_HIVE")]
    pub run_token_hive: Option<String>,
    /// Seconds between key refreshes (0 disables the background refresh).
    #[arg(
        long,
        env = "ROUTED_RUN_TOKEN_KEYS_REFRESH_SECS",
        default_value_t = 300
    )]
    pub run_token_keys_refresh_secs: u64,
    /// PEM bundle of the certificate authorities that sign the HTTPS
    /// certificates of the Keeper's key set (`--run-token-keys-url`) and the
    /// PDP (`--pdp-url`). Replaces the built-in public roots for those two
    /// clients (ADR-0031). Needs one of them.
    #[arg(long, env = "ROUTED_CA_FILE")]
    pub ca_file: Option<std::path::PathBuf>,
    /// File holding the API key routeD presents to the upstream gateway as
    /// `Authorization: Bearer <key>`, replacing the caller's header. Read once
    /// at startup.
    #[arg(long, env = "ROUTED_UPSTREAM_AUTHORIZATION_FILE")]
    pub upstream_authorization_file: Option<std::path::PathBuf>,
    /// Ask a central policy decision point (`OpenID` `AuthZEN` Authorization API)
    /// which model tiers each Run may use. Base URL; routeD calls
    /// `<url>/access/v1/evaluations`. Needs the Run-token options. The PDP can
    /// only remove tiers; no answer is a denial (ADR-0030).
    #[arg(long, env = "ROUTED_PDP_URL")]
    pub pdp_url: Option<String>,
    /// Longest wait for the PDP, in milliseconds.
    #[arg(long, env = "ROUTED_PDP_TIMEOUT_MS", default_value_t = 500)]
    pub pdp_timeout_ms: u64,
    /// Seconds a PDP answer is reused (0 disables caching).
    #[arg(long, env = "ROUTED_PDP_CACHE_SECS", default_value_t = 0)]
    pub pdp_cache_secs: u64,
    /// File holding the bearer credential routeD presents to the PDP.
    #[arg(long, env = "ROUTED_PDP_CREDENTIAL_FILE")]
    pub pdp_credential_file: Option<std::path::PathBuf>,
    /// SPIFFE Workload API socket (`unix:///run/spiffe/sockets/agent.sock` or a
    /// path). With `--spiffe-trust-domain` and `--spiffe-allowed-ids` the
    /// inline ingress serves over mTLS with the X.509-SVID and authorizes
    /// callers by SPIFFE ID (ADR-0029).
    #[arg(long, env = "ROUTED_SPIFFE_SOCKET")]
    pub spiffe_socket: Option<String>,
    /// The SPIFFE trust domain (for example `example.org`).
    #[arg(long, env = "ROUTED_SPIFFE_TRUST_DOMAIN")]
    pub spiffe_trust_domain: Option<String>,
    /// Exact SPIFFE IDs allowed to call, comma separated, all in the trust domain.
    #[arg(long, env = "ROUTED_SPIFFE_ALLOWED_IDS", value_delimiter = ',')]
    pub spiffe_allowed_ids: Vec<String>,
    /// Seconds to wait for the first X.509-SVID at startup.
    #[arg(long, env = "ROUTED_SPIFFE_READY_TIMEOUT_SECS", default_value_t = 30)]
    pub spiffe_ready_timeout_secs: u64,
    /// Salt for prompt hashes.
    #[arg(
        long,
        env = "ROUTED_PROMPT_HASH_SALT",
        default_value = "",
        hide_env_values = true
    )]
    pub prompt_hash_salt: String,
}

/// Ingress mode.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// OpenAI-compatible HTTP forwarder.
    Inline,
    /// Envoy external processor (gRPC).
    Extproc,
}

impl Mode {
    /// Stable lowercase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Inline => "inline",
            Mode::Extproc => "extproc",
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn subcommand_set() {
        let names: Vec<_> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        assert_eq!(names, ["serve", "version"]);
    }

    #[test]
    fn mode_rejects_unknown() {
        assert!(Cli::try_parse_from(["routed", "serve", "--mode", "sidecar"]).is_err());
    }

    #[test]
    fn mode_parses() {
        let cli = Cli::try_parse_from(["routed", "serve", "--mode", "extproc"]).unwrap();
        match cli.command {
            Command::Serve(a) => assert_eq!(a.mode, Mode::Extproc),
            Command::Version => panic!("expected serve"),
        }
    }
}
