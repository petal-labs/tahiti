# Deployment Guide

Use this guide to prepare a Kubernetes cluster and deploy Tahiti. Tahiti is cloud-agnostic and runs on any Linux Kubernetes cluster with KVM and Kata Containers.

## Supported Versions

Pinned runtime components live in [`runtime/components.json`](../runtime/components.json):

| Component | Version / Requirement |
| --- | --- |
| Kubernetes | `>= 1.30` (with `ValidatingAdmissionPolicy` enabled) |
| Kata Containers | `4.3.1` (`RuntimeClass`: `kata-qemu`) |
| Agent Sandbox Controller | `v1.0.11` |
| Node OS | Linux with KVM, `containerd`, and `nftables` |
| Go (admission tests) | Pinned in `.go-version` |
| Rust (build) | Pinned in `rust-toolchain.toml` |

Tahiti runs hostile, multi-tenant workloads only in Kata Containers VMs (`kata-qemu`). The `gvisor` profile is for local development only and requires an explicit code-level acknowledgment (`Adr005LocalDevelopment`).

## 1. Prepare Dedicated Sandbox Nodes

Run sandboxes only on dedicated worker nodes. Do not mix sandbox pods with control-plane pods or host credentials.

On each sandbox node:

1. Install `containerd`, KVM, Kata Containers (`4.3.1`), and `nftables` (see [`deploy/cluster/prepare-node.sh`](../deploy/cluster/prepare-node.sh)).
2. Install the host-level deny-all `nftables` baseline:

```sh
sudo ./deploy/node/install-sandbox-deny.sh \
  --manager <system-node-pod-cidr> \
  --proxy <system-node-pod-cidr>:8444
```

This script installs `deploy/node/tahiti-sandbox-deny.service` and a periodic check timer (`tahiti-sandbox-deny-check.timer`). It blocks all outbound traffic from sandbox pods except the control-plane guest channel (`--manager`) and egress proxy (`--proxy`).

3. Verify the ruleset on the node:

```sh
sudo ./deploy/node/verify-sandbox-deny.sh
```

4. Label and taint the sandbox node so only Tahiti sandbox pods schedule there:

```sh
kubectl label node <node> tahiti.dev/network-baseline=v1
```

## 2. Install Cluster Add-Ons and Admission Policies

1. Install the pinned Agent Sandbox CRDs and controller:

```sh
./scripts/install-agent-sandbox.sh
```

2. Create the hardened sandbox namespace (enforces Pod Security Standards `baseline` and labels the namespace):

```sh
kubectl apply -f deploy/service/sandbox-namespace.yaml
```

3. Apply the Kubernetes `ValidatingAdmissionPolicy` rules for the sandbox namespace:

```sh
kubectl apply -f deploy/service/admission.yaml
```

These admission rules limit the `tahiti` service account to creating only hardened Kata `Sandbox` resources, the read-only checksum `Job`, and Tahiti's three exact `NetworkPolicy` objects.

## 3. Qualify the Kata Production Profile

Before serving production traffic, run the Kata qualification check against your cluster:

```sh
./scripts/qualify-kata-profile.sh
```

This script verifies:

- `RuntimeClass/kata-qemu` exists and schedules on labeled sandbox nodes.
- The guest kernel differs from the host node kernel (proving VM isolation).
- Forbidden host paths (`/dev/kvm`, CRI sockets, metadata endpoints, service-account tokens) are absent inside the guest.
- Default egress is blocked.

## 4. Deploy Tahiti with Helm (Recommended)

Prepare a `values.yaml` file with:

- Your SHA-256 digest-pinned `image.reference` (`@sha256:...`).
- Digest-pinned `config.allowedImages[]` entries.
- Your TLS secret (`tls.crt`, `tls.key`, `client-ca.crt`) and HMAC reference key secret.
- Workload SPIFFE `identities` and optional `egress` / `operators` sections.

Install or upgrade the chart:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  --create-namespace \
  -f values.yaml
```

See [`deploy/helm/tahiti/README.md`](../deploy/helm/tahiti/README.md) for all Helm options. For plain manifest installs without Helm, use [`deploy/service/install-service.sh`](../deploy/service/install-service.sh).

## 5. Verify the Installation

Run `tahiti doctor` inside or against the cluster:

```sh
tahiti doctor --config /etc/tahiti/config.json
```

Run the read-only cluster verification script to test Pod Security Standards, admission dry runs, and default isolation:

```sh
./scripts/verify-default-install.sh
```
