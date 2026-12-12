# Tahiti Helm Chart

Cloud-agnostic, hardened Helm chart for deploying the Tahiti Kata agent sandbox
control plane on any Kubernetes (`>= 1.30`) cluster with `kata-qemu` nodes and
the Kubernetes Agent Sandbox controller.

## Security Guarantees Enforced by the Chart

- **Digest-pinned images only:** `image.reference` and every entry in
  `config.allowedImages` must be pinned by `@sha256:<64 lowercase hex>`. Tag
  references fail `helm template` / `helm upgrade --install`.
- **Kata-only production profile (ADR-005):** `runtimeClassName` must remain
  `kata-qemu`.
- **ADR-060 ValidatingAdmissionPolicies:** Bundled verbatim from
  [`deploy/service/admission.yaml`](../../service/admission.yaml) and installed
  alongside the control plane.
- **Least-privilege RBAC & Pod Security:** `tahiti-system` enforces
  `restricted` PSS; `tahiti-sandboxes` enforces `baseline` PSS; single
  `Recreate` replica running as `65532:65532` with `readOnlyRootFilesystem`,
  `drop: ["ALL"]`, `RuntimeDefault` seccomp, and anti-affinity off sandbox
  nodes.
- **Post-quantum hybrid TLS & CA root freshness:** Control-plane, guest-channel,
  egress, and Kubernetes API links enforce TLS 1.3 with hybrid
  `X25519MLKEM768` via `aws-lc-rs` and 256-bit internal mTLS cipher suites.
  Optional `Secret/tahiti-egress-roots` (`egress.roots`) and
  `egress.upstream_tls` overrides reload atomically on `SIGHUP` without
  changing the attested image digest (see
  [`docs/security.md`](../../../docs/security.md) and
  [`docs/operations.md`](../../../docs/operations.md)).

## Prerequisites

1. Kubernetes cluster (`>= 1.30`) with Kata Containers (`RuntimeClass/kata-qemu`),
   sandbox nodes labeled `tahiti.dev/network-baseline=v1` and tainted
   `tahiti.dev/sandbox=true:NoSchedule`, and the Agent Sandbox controller
   installed (`./scripts/install-agent-sandbox.sh`).
2. Pre-created secrets in `tahiti-system`:
   ```sh
   kubectl create namespace tahiti-system --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n tahiti-system create secret generic tahiti-tls \
     --from-file=server.crt=server.crt \
     --from-file=server.key=server.key \
     --from-file=client-ca.crt=client-ca.crt
   head -c 32 /dev/urandom > reference.key
   kubectl -n tahiti-system create secret generic tahiti-reference-key \
     --from-file=reference.key=reference.key
   rm -f reference.key
   ```

## Install

Create a `my-values.yaml` with your digest-pinned images and SPIFFE workload
identities:

```yaml
image:
  reference: ghcr.io/petal-labs/tahiti@sha256:0000000000000000000000000000000000000000000000000000000000000000

config:
  allowedImages:
    - ghcr.io/petal-labs/tahiti-guest@sha256:1111111111111111111111111111111111111111111111111111111111111111
  identities:
    - principal: spiffe://cluster.local/ns/agents/sa/runner
      tenant: acme
      workspace: prod
      run: run-1
```

Deploy in one command:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  -f my-values.yaml
```

## Verify & Live-Reload

```sh
# Preflight diagnostics
kubectl -n tahiti-system exec deployment/tahiti -- \
  /usr/local/bin/tahiti doctor --config /etc/tahiti/config.json

# Default-deny cluster audit
./scripts/verify-default-install.sh <kube-context> tahiti-sandboxes production

# Live-reload identities, allowed_images, egress rules, egress.upstream_tls, or egress.roots
helm upgrade tahiti deploy/helm/tahiti -n tahiti-system -f my-values.yaml
kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
```
