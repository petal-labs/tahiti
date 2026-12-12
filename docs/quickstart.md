# Quickstart

Tahiti runs without cloud-provider credentials. Use this guide to start Tahiti locally, check a cluster, deploy with Helm, and reload policy without downtime.

## 1. Start Locally (5 Minutes)

Run the local setup script from the repository root:

```sh
./scripts/dev-up.sh
```

This script performs four steps:

1. Creates temporary 7-day Ed25519 mutual TLS certificates for SPIFFE ID `spiffe://dev.tahiti.local/workload/dev-agent` (Ed25519 is fast, compact, and verified by `rustls`/`aws-lc-rs`; production clusters pin `ECDSA-P384` in `deploy/cluster/kubeadm.yaml` and `tahiti-tls`).
2. Creates a 32-byte HMAC audit reference key and writes `.tahiti-dev/config.json`.
3. Builds the `tahiti` and `tahiti-guest` binaries.
4. Runs `tahiti doctor --offline` to check the local configuration and certificates.

To test command execution (`execSandbox` v1.9.0) over real mutual TLS without a Kubernetes cluster, run:

```sh
cargo test -p tahiti --test guest_data_plane
```

## 2. Check Cluster Readiness

Run `tahiti doctor` before you deploy or change a cluster.

Check configuration files, TLS certificates, SPIFFE bindings, `allowed_images`, and audit paths offline:

```sh
tahiti doctor --config /etc/tahiti/config.json --offline
```

Check a live Kubernetes cluster (Kata `RuntimeClass/kata-qemu`, namespace Pod Security Standards, deny-all network policy, and node `nftables` baseline):

```sh
tahiti doctor --config /etc/tahiti/config.json --json
```

`tahiti doctor` exits with code `0` when all required checks pass. It exits with code `1` if any check fails.

## 3. Deploy to Kubernetes with Helm

Install Tahiti on any Kubernetes `>= 1.30` cluster that has `RuntimeClass/kata-qemu` and the Agent Sandbox controller:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  -f my-values.yaml
```

Read [`deploy/helm/tahiti/README.md`](../deploy/helm/tahiti/README.md) for all chart values. Helm rejects `image.reference` or any `config.allowedImages[]` entry that is not pinned by a SHA-256 digest (`@sha256:<64 hex>`).

## 4. Reload Policy Without Restart

You can update workload `identities`, `allowed_images`, egress allow rules, `egress.upstream_tls` overrides, and `egress.roots` CA bundles while `tahiti` runs.

1. Edit `config.json` (or update `ConfigMap/tahiti-config` and/or `Secret/tahiti-egress-roots`).
2. Send `SIGHUP` to the `tahiti` process:

```sh
kill -HUP <tahiti-pid>
```

In Kubernetes, run:

```sh
kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
```

Tahiti checks the new file before it applies the change. Active leases continue without interruption. If the new file is invalid, Tahiti rejects it and keeps the previous valid policy.
