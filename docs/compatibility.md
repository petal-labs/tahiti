# Compatibility

This page lists the versions Tahiti is built and validated against. The
cluster versions are pinned by `deploy/cluster/` and `runtime/components.json`.
The live evidence is in `runtime/evidence/`.

## Supported versions

| Component | Version | Pinned by | Validated |
| --- | --- | --- | --- |
| Node OS | Ubuntu 24.04 LTS, x86-64 | `deploy/cluster/prepare-node.sh` | Fresh install 2026-11-20 |
| Node kernel | Azure 7.0.0-10xx (7.0.0-1017, -1020 observed) | Base image | Qualification 2026-11-19 and 2026-11-20 |
| Kubernetes (kubeadm, kubelet, kubectl) | v1.34.13 | `deploy/cluster/prepare-node.sh`, `deploy/cluster/kubeadm.yaml` | Fresh install 2026-11-20 |
| containerd | 2.4.2 | `deploy/cluster/prepare-node.sh` | Fresh install 2026-11-20 |
| CNI plugins, pod network | kubernetes-cni 1.7.1; flannel v0.27.4 | `deploy/cluster/install-addons.sh` (manifest SHA-256, image digests) | Fresh install 2026-11-20 |
| Kata Containers | 4.3.1, `kata-qemu`, guest kernel 6.18.56 | `deploy/cluster/install-addons.sh` (chart SHA-256, image digests), `runtime/components.json` | Kata qualification and capacity runs |
| Agent Sandbox | v1.0.11 | `scripts/install-agent-sandbox.sh` (manifest SHA-256, controller digest) | Every live run |
| Metrics Server | v0.9.1 | `deploy/cluster/install-addons.sh` | Capacity run and fresh install |
| Hardware | Hardware virtualization (`/dev/kvm`). Validated on Azure `Standard_D8s_v3` sandbox nodes with nested virtualization, and `Standard_D4s_v3` system nodes. | — | Capacity run and fresh install |
| Sandbox protocol | 1.8.0 (`protocol/openapi.yaml`) | `crates/tahiti-protocol` | CI protocol interoperability |
| Rust toolchain | 1.100.0 | `rust-toolchain.toml` | CI |
| Go, PetalFlow | Go 1.27.1; PetalFlow v1.1.0 | `integrations/petalflow/go.mod` | CI PetalFlow lifecycle and Phase 7 gate |
| Browser runtime | Chromium from the pinned `chromedp/headless-shell` digest; the host Chromium the browser broker launches | `runtime/conformance.json`, `deploy/images/bench-browser` | Phase 6 gate; capacity run |

Every other version is unsupported until it passes the same qualification
(`scripts/qualify-kata-profile.sh`). That includes newer patch releases.

## Development only

| Component | Version | Constraint |
| --- | --- | --- |
| gVisor | `release-20261109.0`, `runsc` | ADR-005 local-development profile only. It needs the explicit acknowledgment that it is not production. It is never installed on a production cluster, and never selected as a fallback. |

## Unsupported

| Configuration | Why |
| --- | --- |
| `runc`, or any RuntimeClass whose handler is not `kata-qemu`, for hosted sandboxes | It has no VM boundary (ADR-005). The driver refuses to create a sandbox, and the admission policy refuses, from the service's account, any Sandbox not pinned to `kata-qemu` (ADR-060). A cluster may still offer such a class, as AKS does with its reconciled `runc`. `scripts/verify-default-install.sh` requires the refusal, proven with a `runc` Sandbox, instead of the class's absence. |
| Kata on nodes without hardware virtualization | Kata cannot boot its VM there. The sandbox fails instead of falling back. |
| Sandbox nodes without the deny-all baseline | The driver schedules only on nodes labelled `tahiti.dev/network-baseline=v1`, which is set after the baseline is verified (ADR-018). |
| Mutable image tags for sandbox workloads | Images must be pinned by digest, and admitted with signed provenance (ADR-044). |
| Multiple lease managers sharing one state file | The manager boundary is single-process (`docs/manager-state.md`). A second manager is refused, by the state file's lock on one host and by the rollback anchor across hosts (ADR-062). No failover exists: residual risk R1 in [`release-blockers.md`](release-blockers.md). |
| ARM64 sandbox nodes | Not qualified. |
