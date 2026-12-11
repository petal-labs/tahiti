# 5-Minute Local Quickstart & Cloud-Agnostic Deployment

Tahiti runs with zero cloud-provider credentials. Use `scripts/dev-up.sh` for a
5-minute local development setup and the Helm chart under `deploy/helm/tahiti/`
for any Kubernetes cluster with Kata Containers.

## 1. Local Dev Quickstart (No Cloud Credentials)

```sh
./scripts/dev-up.sh
```

This generates ephemeral Ed25519 mTLS certificates (with SPIFFE identity
`spiffe://dev.tahiti.local/workload/dev-agent`), a 32-byte HMAC file-audit
reference key, and a validated `.tahiti-dev/config.json`, builds `tahiti` and
`tahiti-guest`, and verifies everything with `tahiti doctor --offline`.

To test real mTLS command execution (`execSandbox` v1.9 bounded stdout/stderr
and exit code) against an in-process guest helper without a cluster:

```sh
cargo test -p tahiti --test guest_data_plane
```

## 2. Preflight Diagnostics (`tahiti doctor`)

Before rolling out to any cluster, validate TLS material, SPIFFE bindings,
`allowed_images`, audit paths, Kata `RuntimeClass/kata-qemu`, namespace Pod
Security Standards, deny-all isolation policy, and node `nftables` attestation:

```sh
# Offline config/PKI check
tahiti doctor --config /etc/tahiti/config.json --offline

# Live cluster check (also supports --json for CI/CD gates)
tahiti doctor --config /etc/tahiti/config.json --json
```

`tahiti doctor` exits `0` only when all required checks pass and `1` on any
failure.

## 3. Single-Command Kubernetes Deployment (Helm)

On any Kubernetes (`>= 1.30`) cluster with `RuntimeClass/kata-qemu` and the
Agent Sandbox controller:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  -f my-values.yaml
```

See [`deploy/helm/tahiti/README.md`](../deploy/helm/tahiti/README.md) for the
full `values.yaml` reference. Both `image.reference` and every
`config.allowedImages[]` entry are validated to be SHA-256 digest-pinned
(`@sha256:<64 hex>`) at template render time.

## 4. Dynamic Policy Reload (No Pod Restart)

After editing identity bindings, `allowed_images`, or per-identity egress rules
in `config.json` (or updating `ConfigMap/tahiti-config`), send `SIGHUP` to the
running `tahiti` process:

```sh
kill -HUP <tahiti-pid>
# or in Kubernetes:
kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
```

Valid updates take effect atomically without interrupting active leases. Invalid
configurations (unknown fields, tag image references, malformed SPIFFE URIs, or
operator/workload overlap) are rejected and leave the previous valid policy
intact.
