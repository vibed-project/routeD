# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); routeD is pre-1.0, so
minor versions may still break APIs.

## [Unreleased]

Nothing yet.

## [0.1.9] - 2026-12-27

Three optional ways to control who may use routeD, for use with hiveD: a
hiveD Run token on the forwarding path, SPIFFE workload identity with mTLS,
and a central PDP that narrows model tiers per caller. All are off by
default; nothing changes without their flags. hiveD v0.5.0 sends Run tokens
with audience `routed` (`HIVED_MODEL_AUTH=routed`) and can call routeD over
SPIFFE mTLS. Also dependency updates without behaviour change.

### Added

- Optional hiveD Run-token authentication on the forwarding path (ADR-0028,
  routeD#82). With `--run-token-keys-url` or `--run-token-keys-file` set, every
  forwarded request needs a Keeper-signed PASETO v4.public Run token with
  audience `routed`, verified offline; otherwise it is refused with `401` in
  the OpenAI error envelope. Decisions, the decision journal, spans and the
  `routed.decision` log line record the hive, Colony and Run (new optional
  `caller` field). The token is not forwarded to the gateway;
  `--upstream-authorization-file` sets the key routeD presents instead. Off by
  default: nothing changes without a key source. Inline mode only; extproc
  refuses to start with it. New crate `routed-authn`.
- Optional SPIFFE workload identity (ADR-0029, routeD#83). With
  `--spiffe-socket`, `--spiffe-trust-domain` and `--spiffe-allowed-ids` set,
  the inline ingress serves over mTLS with the X.509-SVID from the Workload
  API (rotating without a restart), authorizes callers by exact SPIFFE ID,
  accepts JWT-SVIDs (audience `routed`) on the decision API, and records the
  caller's `spiffeId` in each decision, the journal, the span and the log
  line. Off by default: nothing changes without it. Inline mode only. New
  crate `routed-spiffe`; the chart gains `probeScheme` (default `HTTP`).
- Optional central PDP (OpenID AuthZEN) that narrows model tiers per Run,
  Colony or person (ADR-0030, routeD#84). With `--pdp-url` set (and Run-token
  authentication on), routeD sends one batch evaluation per forwarded request
  and eliminates the tiers the PDP denies (`pdp.denied`); it can never add a
  tier. No answer, an error or a malformed answer denies every tier. Answers
  can be cached (`--pdp-cache-secs`). Decisions gain an optional `pdp` object,
  also in the journal, spans and the log line. Off by default; nothing changes
  without `--pdp-url`.

### Changed

- Dependency updates: `envoy-types` 0.8, `rcgen` 0.14, `protox` 0.10,
  `prometheus-client` 0.26 and Rust minor updates. No behaviour change.

### Fixed

- A Keeper key set (`--run-token-keys-url`) or PDP (`--pdp-url`) behind a
  private CA could not be reached over HTTPS: only the built-in public roots
  were trusted and nothing could change that (ADR-0031, routeD#89). The new
  `--ca-file` (`ROUTED_CA_FILE`) takes a PEM bundle that those two clients
  trust instead of the public roots. Without it nothing changes.

## [0.1.8] - 2026-12-13

Certificates now reload without a restart, and `RouterProfile` security
detectors load dedicated PII and prompt-injection models. Profiles with
complete detector definitions need an ONNX-enabled router; the old detector
form without `tokenizerUri` keeps working (with a warning) and stays unused.
Also fixes builds with the `onnx` feature, broken since 0.1.5.

### Added

- Certificates reload without a restart (ADR-0026). The operator's snapshot
  gRPC server and admission webhook re-read their TLS directory for new
  connections when the files change (checked at most every 5 seconds), and
  the router re-reads its client certificates on every reconnect, so
  cert-manager renewals and CA rotations apply once the kubelet updates the
  mounted Secret. A rotation that cannot be loaded keeps the previous
  certificates and logs a warning. Established connections keep their
  session.
- Dedicated PII and prompt-injection detector models (ADR-0027).
  `RouterProfile.spec.security.piiDetector` (token classification) and
  `injectionDetector` (sequence classification) now load ONNX models in the
  Hugging Face export convention, with new `tokenizerUri`, `labels` and
  `maxSequenceLength` fields. They wrap whichever classifier the profile
  uses and can only add findings: entities merge with the heuristic ones and
  the risk score is the maximum. PII labels map model classes to routeD
  entities (`B-PER=PERSON`). Long texts are scanned in windows. Needs the
  `onnx` feature, like ONNX classifiers.

### Changed

- A detector written in the old form (`type: onnx` and `uri` without
  `tokenizerUri`), which was accepted and ignored, now compiles with a
  warning and stays ignored; complete detectors are loaded, and a router
  without the `onnx` feature then refuses readiness.

### Fixed

- Webhook certificate rotation as documented (delete the Secret, then
  `helm upgrade`) left the operator serving the old certificate against the
  new `caBundle` until the pod was restarted; it now heals once the Secret
  is updated.
- Builds with the `onnx` feature (the ONNX classifier and learned router)
  failed to compile since the `ort` 2.0.0-rc.15 update on 2026-12-06, which
  requires an explicit ONNX Runtime environment. Released images are not
  affected (they are built without the feature). CI now builds and tests the
  feature (`make onnx`).

## [0.1.7] - 2026-12-13

Operational improvements, no security fixes: opt-in rotation for the feedback
journal, a PodDisruptionBudget and scheduling values for the operator, and a
maintained, pure-Rust YAML parser in place of the unmaintained
`unsafe-libyaml`. Every documented policy compiles to the same snapshot as
before.

### Added

- Feedback journal rotation (ADR-0025): `--feedback-rotate-bytes`,
  `--feedback-rotate-secs` and `--feedback-keep` (chart:
  `feedback.rotate.{maxBytes,maxAgeSeconds,keep}`) rotate `decisions.jsonl` and
  `feedback.jsonl` logrotate style (`<name>.1` newest). Off by default. A
  record is never split across files, and a failed rotation keeps appending.
  Shippers must follow renames.
- Trainer: `--decisions` and `--feedback` take several files, so
  `decisions.jsonl*` covers a rotated journal; the latest feedback per
  decision wins regardless of file order.
- Chart: `operator.podDisruptionBudget` (off by default; `minAvailable` or
  `maxUnavailable`). The chart refuses a budget that would block every node
  drain, such as `minAvailable: 1` with one replica, and one that sets both
  fields.
- Chart: `operator.affinity`, `operator.topologySpreadConstraints`,
  `operator.nodeSelector` and `operator.tolerations`. The operator pods could
  not be spread across nodes through chart values before, which the
  `failurePolicy: Fail` guidance asks for.

### Changed

- Policy YAML is parsed with `serde-saphyr` (pure Rust, no `unsafe`) in place
  of `serde_yaml_ng`, which pulled in the unmaintained `unsafe-libyaml`
  (RUSTSEC-2024-0449; its `cargo deny` exception is gone). Scalars resolve as
  before (YAML 1.2 core schema: `yes` and `on` stay strings), and every
  example and sample compiles to a byte-identical snapshot. Visible
  differences: syntax errors show line, column and a source excerpt; a
  leading UTF-8 byte-order mark is accepted; YAML merge keys (`<<:`) work, as
  they do in `kubectl`; "document N" in schema errors counts non-empty
  documents only. Alias expansion and document size are bounded by the
  parser's budget.

### Fixed

- Trainer: `uv run routed-train`, as documented, failed with "Failed to
  spawn: routed-train" because `pyproject.toml` had no build backend, so uv
  never installed the script. It now declares hatchling.

## [0.1.6] - 2026-12-13

A security release: in v0.1.5 and earlier, an `X-Routed-Data-Class` hint
could loosen a decision when a tier allows a higher-ranked data class but not
a lower-ranked one. Upgrade, and check `routedctl validate` for the new
`allowedDataClasses` warning.

### Security

- An untrusted `X-Routed-Data-Class` hint could loosen a decision (ADR-0024).
  The engine checked tiers only against the single most restrictive data
  class. With a tier that allows a higher-ranked class but not a lower-ranked
  one (for example `allowedDataClasses: [personal]` without `internal`), a
  request detected as `internal` was blocked, but the same request with
  `X-Routed-Data-Class: personal` was routed to that tier. Tiers must now
  satisfy every applicable data class (hinted, inferred and PII-detected);
  the decision still reports the most restrictive one. Monotonic
  configurations decide exactly as before. Found by the `hints_only_restrict`
  property test; its failing case is now saved, and golden example 027
  covers the scenario.

### Added

- Private registries for `oci://` model artifacts (ADR-0023):
  `ROUTED_REGISTRY_AUTH_FILE` points at a Docker config JSON (for example a
  mounted `kubernetes.io/dockerconfigjson` Secret). Credentials are matched by
  registry host and answer Bearer (token request) or Basic challenges. The
  file is read on every pull, so rotated Secrets apply without a restart. A
  set but broken file fails every `oci://` pull. Credentials only travel over
  HTTPS (loopback excepted), are never forwarded on redirects, and never
  appear in logs or errors. Credential helpers are not run. Closes the last
  artifact gap in the threat model.
- Chart: `extraVolumeMounts` for the router container, so volumes from
  `extraVolumes` (a writable model cache, the cosign key, registry
  credentials) can be mounted.
- `docs/operations.md`: guidance for running the admission webhook with
  `failurePolicy: Fail` (what it gates, replicas and a PodDisruptionBudget,
  install ordering, break glass). Closes that known gap in the threat model.
- Compiler warning when a `ModelTier` allows a data class but not a
  lower-ranked one: such a tier never receives requests that carry both.

### Changed

- `routed-decision`: `hard_constraint_violation` and `request_fact_violation`
  take the applicable data classes (`&[&CompiledDataClass]`) instead of one.

## [0.1.5] - 2026-12-12

A security release: upgrade from v0.1.4, whose images and SBOMs carry the
affected `serde_json`.

### Security

- `serde_json` 1.0.154 -> 1.0.157:
  - RUSTSEC-2026-0650: a crafted `"$serde_json::private::RawValue"` key
    bypassed the nesting-depth limit and could overflow the stack while
    parsing a `Value`. routeD enables the `raw_value` feature and parses
    untrusted request and feedback bodies into `Value`, so this was reachable
    from callers; body size limits bound but do not rule it out.
  - RUSTSEC-2026-0649 (RawValue from a `Map`) and RUSTSEC-2026-0659 (`bool`
    map keys): routeD uses neither pattern and was not exposed.
- Yanked `serde` / `serde_core` / `serde_derive` 1.0.229 -> 1.0.230 and
  `ecdsa` 0.17.0 -> 0.17.1.

### Fixed

- Inline ingress: a request body over `max_body_bytes` now gets its 413
  delivered reliably. After the limit is hit the router reads and discards a
  bounded tail (at most 1 MiB or 1 s) before answering, and the 413 carries
  `Connection: close`. Previously the connection was closed while the client
  was still uploading, so clients that report the failed write first (hyper
  1.13 does) saw a broken pipe instead of the 413. Oversized bodies are still
  never buffered beyond the limit nor forwarded upstream.

### Changed

- Rust toolchain 1.92.0 -> 1.95.0 (`rust-toolchain.toml`, toolchain and
  image Containerfiles, CI and release workflows); workspace `rust-version`
  is now 1.95. Two new clippy lints fixed in code (`map_unwrap_or`,
  `duration_suboptimal_units`).
- `kube` 4.2 -> 5.3 and `k8s-openapi` 0.28 -> 0.29 (still `v1_34`). kube 5.2+
  carries the fix for RUSTSEC-2026-0600 (openssl-tls connector trusting the
  default OpenSSL CA store); routeD uses `rustls-tls` and was not exposed.
  Generated CRDs are unchanged.
- `clap` 4.6.7 -> 4.6.10.
- `hyper` 1.12.0 -> 1.13.0.

## [0.1.4] - 2026-11-29

A security release: the v0.1.3 images and SBOMs were built before these
updates and contain the affected versions. Upgrade to v0.1.4.

### Security

- Dependency updates clearing the RustSec advisories that failed `cargo deny`:
  - `rustls` 0.23.43 -> 0.23.46 (RUSTSEC-2026-0285, RUSTSEC-2026-0346,
    RUSTSEC-2026-0348, RUSTSEC-2026-0349).
  - `webpki-roots` 1.0.9 -> 1.0.12 (RUSTSEC-2026-0381) and `rustls-webpki`
    0.103.15 -> 0.103.17 (RUSTSEC-2026-0382).
  - `tokio` 1.53.1 -> 1.54.1 (RUSTSEC-2026-0386, unsound `AsyncFd`
    constructors).
  - `p256` 0.13 -> 0.14, which moves `crypto-bigint` 0.5.5 -> 0.7.11
    (RUSTSEC-2026-0387, constant-time timing issues). routeD only verifies
    cosign signatures with public keys, so it was not exposed, but no 0.5.x
    fix exists.
  - `pulldown-cmark` 0.13.4 -> 0.13.6 (RUSTSEC-2026-0414, RUSTSEC-2026-0433).
  - `url` 2.5.8 -> 2.5.9 (RUSTSEC-2026-0592).
  - `kube` family 4.2.0 -> 4.2.1 (RUSTSEC-2026-0600). routeD uses
    `rustls-tls`, not the affected `openssl-tls`, so it was not exposed.
  - Yanked `chacha20` 0.10.1 -> 0.10.2.
- `deny.toml`: removed the stale ignore for RUSTSEC-2024-0436 (`paste`),
  which cargo-deny no longer matches.

## [0.1.3] - 2026-08-23

### Added

- Cosign signature verification for `oci://` model artifacts (ADR-0022):
  `ROUTED_ARTIFACT_COSIGN_PUB` (an ECDSA P-256 `cosign.pub`) makes a valid
  cosign signature naming the pinned manifest digest mandatory for every
  `oci://` artifact, checked before any bytes are fetched. Fail closed:
  an unusable key or missing signature is an error, never a fallback to
  pin-only trust. `https://` and `file://` artifacts keep pin-only trust.
- Documentation site published to GitHub Pages.

### Changed

- Dependency bump (docker/setup-qemu-action v4).

## [0.1.2] - 2026-08-23

### Added

- Mutual TLS for snapshot distribution (ADR-0021): `routed-proto::tls`
  builds server/client configs from a `tls.crt`/`tls.key`/`ca.crt`
  directory (Kubernetes TLS-secret layout plus the peer CA). The operator
  gains `--snapshot-tls-dir` (requires CA-signed client certificates);
  routed gains `--snapshot-tls-dir` / `--snapshot-tls-domain`. Plain TCP
  remains the default.

### Changed

- Dependency bump (docker/setup-buildx-action v4).

## [0.1.1] - 2026-08-23

### Added

- Pluggable authentication seam for the decision APIs (ADR-0020): an
  `Authenticator` trait in `routed-ingress-inline` with an allow-all
  default, composed via `AppState::with_authenticator`. `/v1/decide` and
  `/v1/feedback` enforce it before any body read; denials use the standard
  OpenAI error envelope (401/403). Default behaviour is unchanged.
- Chart: `extraContainers` and `extraVolumes` passthrough on the router
  Deployment, for sidecars that share the pod (for example log shippers
  reading the feedback journal).

### Changed

- Release pipeline: build-record artifact upload disabled and the publish
  job's artifact download scoped to what it publishes, fixing the
  transient publish failures seen during v0.1.0.
- Dependency bumps (tokenizers 0.23, actions/checkout v7,
  softprops/action-gh-release v3, upload/download-artifact v7).

## [0.1.0] - 2026-08-23

First release: the complete decision layer described in the README - both
ingress modes, the operator with admission validation, local ONNX
inference, the learning loop, and the offline CLI. Highlights below; the
threat model lives in `docs/threat-model.md` and the supply-chain story in
ADR-0019 (signed images, SBOMs, digest-pinned artifacts including
`oci://` pulls).

### Added
- Phase 6 learning loop: `--feedback-dir` persists two append-only JSONL
  streams (ADR-0018) - the decision journal (closed-vocabulary findings and
  routing facts, never request content) and accepted `POST /v1/feedback`
  bodies - via a bounded channel that never blocks the request path
  (`crates/feedback`, `FeedbackSink` seam; Helm `feedback.enabled`). The
  learned router closes the loop: `trainer/` (`uv run routed-train`, numpy
  only) joins the streams, featurises with the shared `routed-features/1`
  layout, fits a logistic model and exports the ONNX contract (`features`
  in, `quality`/`confidence` out) that `OnnxQualityPredictor` (feature
  `onnx`) loads from `learnedRouter.uri` into the engine's
  `QualityPredictor` seam - predictions only refine `predictedQuality`,
  gated per policy by `minConfidence`. `routedctl validate` gains
  `--emit-snapshot` (the trainer's tier-feature source, single compiler),
  and `routedctl simulate` replays JSONL request logs offline into
  outcome / tier / cost / block summaries. Every routedctl subcommand is
  now implemented.
- Phase 5 ext_proc ingress: `routed serve --mode extproc` joins Envoy-based
  gateways as an `ext_proc` v3 external processor (ADR-0017), reusing the
  inline decision pipeline over shared state: buffered request bodies are
  decided, `ROUTE` mutates the body in place, `BLOCK` and dry-run become
  immediate responses with the shared OpenAI envelope, inbound `x-routed-*`
  headers are stripped even for pass-through traffic (skipped via
  `mode_override`), and the caller gets `X-Routed-*` response headers in the
  response-headers phase. Response bodies never pass through routeD.
  Generated protos come from the `envoy-types` crate; in-process protocol
  tests drive the generated Envoy client against the real tonic server, and
  the kind e2e gains a real-Envoy scenario. Gateway guides land under
  `docs/integration/` (LiteLLM, Envoy AI Gateway, agentgateway / kgateway,
  Kong).
- Phase 4 local inference: `crates/artifact` resolves digest-pinned model
  artifacts (`https://...@sha256:` mandatory pinning, `file://`, `oci://`
  reserved) into a content-addressed cache with atomic verified writes;
  `routedctl models pull` pre-warms it. The ONNX classifier (feature
  `onnx`, ADR-0016) runs a multi-head encoder (task / complexity /
  sensitivity / risk) through `ort` in load-dynamic mode with the
  `tokenizers` crate, composing with the heuristics so the model can only
  tighten findings (PII spans stay heuristic, risk = max(model,
  heuristics)). `RouterProfile.spec.classifier.tokenizerUri` joins the CRD;
  `type: onnx` without both artifact URIs is a compile error. `make onnx`
  fetches the Microsoft `libonnxruntime.so` and runs the feature's clippy /
  tests / p95 < 30 ms gate; criterion benches cover the classifier.
  Committed fixtures (model + tokenizer) are regenerable via
  `trainer/scripts/make_classifier_fixture.py`. Dedicated PII / injection
  detector models are deferred (ADR-0016).
- Validating admission webhook (phase 3 fast-follow, ADR-0015): the operator
  serves `POST /validate` over TLS, validating CRD writes with the same
  compiler as the reconciler against current cluster state with the incoming
  object substituted. Denials carry only error diagnostics attributed to the
  written object; warnings return as admission warnings. Fail-open by
  default (`operator.webhook.failurePolicy=Ignore`); the chart generates a
  self-signed certificate on first install and reuses it across upgrades so
  the `caBundle` and the served certificate always agree. The kind e2e
  verifies a broken `RoutingPolicy` is denied with the compiler diagnostic.
- Phase 3 operator: `routed-operator` reconciles `ModelTier`, `DataClass`,
  `RoutingPolicy` and `RouterProfile` cluster-wide into one compiled snapshot
  per change (`routed-policy`, unchanged), distributed to `routed` over a new
  `SnapshotService` gRPC stream (`crates/proto`) and, as a fallback, a
  `ConfigMap` the Helm chart mounts as a file. `status.conditions` (`Ready`)
  and `RoutingPolicy.status.compiledHash` are written from compile
  diagnostics; `coordination.k8s.io` `Lease`-based leader election gates
  status/`ConfigMap` writes without gating gRPC serving, so every replica
  answers watchers independently. `routed serve` gains `--snapshot-addr`
  (gRPC) and `--snapshot-path` (compiled-file fallback) sources alongside
  phase 2's `--resources`. Helm: operator `Service`, probes, `POD_NAME`,
  tightened operator `ClusterRole`, router RBAC removed (the router never
  calls the Kubernetes API). ADR-0014.
- Phase 2 inline ingress: `routed serve --mode inline` (axum/hyper) with a
  zero-buffering streaming forwarder, byte-preserving `model` / reasoning
  rewrites, `X-Routed-*` response headers, BLOCK as OpenAI 403, dry-run,
  `POST /v1/decide`, `POST /v1/feedback` (accepted + logged), `/healthz`,
  `/readyz`, Prometheus `/metrics`, OTLP `routed.decision` spans, file-based
  snapshot source with hot reload, `type: http` classifier, mock gateway,
  in-process integration tests (streaming byte identity, gated release, cancel
  propagation, idle watchdog, security table) and a kind e2e (`make e2e`).
  Helm: probes, resources ConfigMap, OTLP endpoint. ADRs 0012-0013.
- Phase 1 core engine: `routed.io/v1alpha1` CRD types with generated manifests
  (`routedctl crd gen`), the policy compiler producing content-hashed snapshots,
  the deterministic decision engine (hard constraints before scoring, four
  objective modes, fallback semantics), heuristic classifier with regex/checksum
  PII and injection heuristics, restriction-only header hints, `routedctl
  validate` and `routedctl explain`, 23 golden examples, property tests, and
  the engine latency gate. ADRs 0006-0011.
- Phase 0 scaffold: Cargo workspace (one crate per architectural seam), containerized
  Rust toolchain, Makefile/CI mirror, governance files, ADRs 0001-0005, Helm chart
  skeleton, empty-but-compiling `routed`, `routed-operator`, and `routedctl` binaries.
