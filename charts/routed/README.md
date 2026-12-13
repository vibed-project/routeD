# routed Helm chart

Installs the routeD semantic router (and optionally the operator).

From the published OCI chart:

```sh
helm install routed oci://ghcr.io/vibed-project/charts/routed --version 0.1.7 \
  --set mode=inline --set upstream=http://litellm:4000
```

From a source checkout:

```sh
helm install routed ./charts/routed --set mode=inline --set upstream=http://litellm:4000
```

| Value | Default | Description |
|-------|---------|-------------|
| `mode` | `inline` | `inline` forwarder or `extproc` Envoy external processor |
| `upstream` | `""` | Gateway URL for inline mode |
| `image.repository` / `image.tag` | `ghcr.io/vibed-project/routed` / appVersion | Router image |
| `replicaCount` | `1` | Router replicas |
| `service.port` / `service.extprocPort` | `8080` / `9002` | HTTP and ext_proc gRPC ports |
| `routing.enabled` / `routing.files` / `routing.existingConfigMap` | `false` | Routing resources mounted as a ConfigMap; the snapshot source for operator-less installs, ignored when `operator.enabled` is true |
| `feedback.enabled` / `feedback.dir` | `false` / `/var/lib/routed/feedback` | Persist the decision journal and feedback (ADR-0018) on an emptyDir |
| `feedback.rotate.maxBytes` / `maxAgeSeconds` / `keep` | `0` / `0` / `5` | Rotate the journal by size and age, keeping this many rotated files per stream (ADR-0025) |
| `otlpEndpoint` | `""` | OTLP gRPC endpoint for trace export |
| `extraEnv` | `[]` | Extra environment variables for the router container |
| `extraContainers` / `extraVolumes` | `[]` | Sidecars and volumes appended to the router pod |
| `extraVolumeMounts` | `[]` | Volume mounts for the router container (model cache, cosign key, registry credentials) |
| `operator.enabled` | `false` | Deploy the operator |
| `operator.distribution` | `grpc` | How the router receives snapshots: `grpc` stream or `configmap` file mount |
| `operator.leaderElect` | `true` | Leader election for the operator |
| `operator.watchNamespace` | `""` | Restrict the operator to one namespace |
| `operator.webhook.enabled` / `operator.webhook.failurePolicy` | `false` / `Ignore` | Validating admission webhook (ADR-0015); `Fail` for hard gating |
| `operator.podDisruptionBudget.enabled` / `minAvailable` / `maxUnavailable` | `false` / `1` / `""` | PodDisruptionBudget for the operator; set one of the two, and keep `replicaCount` above `minAvailable` |
| `operator.affinity` / `topologySpreadConstraints` / `nodeSelector` / `tolerations` | empty | Scheduling for the operator pods |
| `podSecurityContext` / `securityContext` | hardened | Non-root, read-only FS, no capabilities |

The chart uses `apiVersion: v2` and only Helm 3 compatible constructs; it is
linted with Helm 4 in CI. The CRDs ship under `crds/` (generated from
`crates/api` by `make crd-gen`). Helm installs them on first install only;
upgrade them with `kubectl apply -f config/crd/` before upgrading the chart.
