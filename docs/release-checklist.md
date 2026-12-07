# Release checklist

This checklist ties each accepted decision and each gate to its evidence. A
1.0 candidate needs all of the following:

- every row below verified;
- every gate green;
- Phase 8 complete;
- no critical or high exploitable finding;
- every blocker in [`release-blockers.md`](release-blockers.md) closed, or
  explicitly accepted, with an owner, at the Phase 8 gate (#57).

A passing suite is evidence, not a security guarantee. The release also
needs explicit security sign-off.

## Accepted decisions

Every architecture decision in `docs/adr/` is accepted. The decisions on
workspace isolation, the Agent Sandbox substrate, state, network and
credentials, and the browser direction were also approved in the project
plan. Their enforced parts live in the repository ADRs listed here.

| Decision | Summary | Verified by | Open gaps |
| --- | --- | --- | --- |
| [ADR-001](adr/001-bootstrap-conventions.md) | Rust workspace bootstrap conventions | Phase 0 gate ([#7](https://github.com/petal-labs/tahiti/issues/7)); `Bootstrap contract and negative gates`, `Format`, `Clippy`, `Unsafe code policy`, `Dependency policy` jobs | None |
| [ADR-002](adr/002-workload-authentication.md) | Workload authentication | Phase 1 gate ([#13](https://github.com/petal-labs/tahiti/issues/13)), `scripts/verify-phase1-gate.sh`; `tests/auth_policy_contract.sh` | None |
| [ADR-003](adr/003-authorization-context.md) | Immutable authorization context | Phase 1 gate ([#13](https://github.com/petal-labs/tahiti/issues/13)), `scripts/verify-phase1-gate.sh` | None |
| [ADR-005](adr/005-runtime-selection.md) | Runtime selection | Phase 1 gate ([#13](https://github.com/petal-labs/tahiti/issues/13)), `scripts/verify-phase1-gate.sh`; Kata qualification ([#52](https://github.com/petal-labs/tahiti/issues/52), `runtime/evidence/azure-2026-11-19-kata-production.json`); capacity ([#55](https://github.com/petal-labs/tahiti/issues/55), `docs/capacity-performance.md`); `RT-RUNTIME-001` | None |
| [ADR-009](adr/009-control-protocol.md) | Control protocol format | Phase 0 gate ([#7](https://github.com/petal-labs/tahiti/issues/7)); `Bootstrap contract and negative gates`, `Format`, `Clippy`, `Unsafe code policy`, `Dependency policy` jobs; `Protocol interoperability` job; `tests/protocol_schema_contract.sh` | None |
| [ADR-010](adr/010-supply-chain-policy.md) | Supply-chain and CI policy | Phase 0 gate ([#7](https://github.com/petal-labs/tahiti/issues/7)); `Bootstrap contract and negative gates`, `Format`, `Clippy`, `Unsafe code policy`, `Dependency policy` jobs; `Supply-chain evidence` and signed-provenance jobs | None |
| [ADR-011](adr/011-threat-probe-harness.md) | Reusable threat probe harness | Phase 0 gate ([#7](https://github.com/petal-labs/tahiti/issues/7)); `Bootstrap contract and negative gates`, `Format`, `Clippy`, `Unsafe code policy`, `Dependency policy` jobs; `Run threat probes (container-vm)` step | None |
| [ADR-012](adr/012-guest-channel.md) | Authenticated guest channel | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; live guest conformance in Kata ([#79](https://github.com/petal-labs/tahiti/issues/79), `runtime/evidence/azure-2026-11-22-guest-conformance.json`) | None |
| [ADR-013](adr/013-guest-exec.md) | Guest exec without an implicit shell | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; live guest conformance in Kata ([#79](https://github.com/petal-labs/tahiti/issues/79), `runtime/evidence/azure-2026-11-22-guest-conformance.json`) | None |
| [ADR-014](adr/014-process-tree-budgets.md) | Process-tree cancellation and exec budgets | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; live guest conformance in Kata ([#79](https://github.com/petal-labs/tahiti/issues/79), `runtime/evidence/azure-2026-11-22-guest-conformance.json`) | None |
| [ADR-015](adr/015-confined-workspace-reads.md) | Confined workspace reads and listings | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; live guest conformance in Kata ([#79](https://github.com/petal-labs/tahiti/issues/79), `runtime/evidence/azure-2026-11-22-guest-conformance.json`) | None |
| [ADR-016](adr/016-atomic-workspace-writes.md) | Atomic workspace writes and directory creation | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; live guest conformance in Kata ([#79](https://github.com/petal-labs/tahiti/issues/79), `runtime/evidence/azure-2026-11-22-guest-conformance.json`); atomic write follow-ups ([#77](https://github.com/petal-labs/tahiti/issues/77)) in the same gate | None |
| [ADR-017](adr/017-sandbox-network-isolation-baseline.md) | Sandbox network isolation baseline | Phase 2 gate ([#19](https://github.com/petal-labs/tahiti/issues/19)), `scripts/verify-phase2-gate.sh`; `tests/network_baseline_contract.sh` | None |
| [ADR-018](adr/018-node-network-baseline.md) | Node-enforced network deny-all baseline | Phase 3 gate ([#25](https://github.com/petal-labs/tahiti/issues/25)), `scripts/verify-phase3-gate.sh`; `Network deny-all baseline` job | None |
| [ADR-019](adr/019-egress-proxy-identity.md) | Authenticated egress proxy identity | Phase 3 gate ([#25](https://github.com/petal-labs/tahiti/issues/25)), `scripts/verify-phase3-gate.sh`; `Network deny-all baseline` job | None |
| [ADR-020](adr/020-egress-dns-and-ip-controls.md) | Egress DNS resolution and IP controls | Phase 3 gate ([#25](https://github.com/petal-labs/tahiti/issues/25)), `scripts/verify-phase3-gate.sh`; `Network deny-all baseline` job | None |
| [ADR-021](adr/021-egress-redirects-and-protocols.md) | Egress redirect and protocol revalidation | Phase 3 gate ([#25](https://github.com/petal-labs/tahiti/issues/25)), `scripts/verify-phase3-gate.sh`; `Network deny-all baseline` job | None |
| [ADR-022](adr/022-egress-accounting-and-quotas.md) | Egress accounting and per-workspace quotas | Phase 3 gate ([#25](https://github.com/petal-labs/tahiti/issues/25)), `scripts/verify-phase3-gate.sh`; `Network deny-all baseline` job | None |
| [ADR-023](adr/023-opaque-credential-references.md) | Opaque credential references and metadata boundary | Phase 4 gate ([#31](https://github.com/petal-labs/tahiti/issues/31)), `scripts/verify-phase4-gate.sh` | None |
| [ADR-024](adr/024-broker-action-authorization.md) | Broker action authorization by identity and exact scope | Phase 4 gate ([#31](https://github.com/petal-labs/tahiti/issues/31)), `scripts/verify-phase4-gate.sh` | None |
| [ADR-025](adr/025-broker-internal-oauth-execution.md) | OAuth tokens remain inside trusted broker execution | Phase 4 gate ([#31](https://github.com/petal-labs/tahiti/issues/31)), `scripts/verify-phase4-gate.sh` | None |
| [ADR-026](adr/026-exact-action-approval-grants.md) | Approval grants bind exact broker actions | Phase 4 gate ([#31](https://github.com/petal-labs/tahiti/issues/31)), `scripts/verify-phase4-gate.sh` | None |
| [ADR-027](adr/027-broker-revocation-and-failure-semantics.md) | Broker revocation is fresh, durable, and fail closed | Phase 4 gate ([#31](https://github.com/petal-labs/tahiti/issues/31)), `scripts/verify-phase4-gate.sh` | None |
| [ADR-028](adr/028-encrypted-workspace-volumes.md) | Encrypted workspace volume claims | Phase 5 gate ([#36](https://github.com/petal-labs/tahiti/issues/36)), `scripts/verify-phase5-gate.sh` | B5 |
| [ADR-029](adr/029-safe-workspace-pause-resume.md) | Safe workspace compute pause and resume | Phase 5 gate ([#36](https://github.com/petal-labs/tahiti/issues/36)), `scripts/verify-phase5-gate.sh` | None |
| [ADR-030](adr/030-secret-free-disk-snapshot-manifests.md) | Secret-free disk snapshot manifests | Phase 5 gate ([#36](https://github.com/petal-labs/tahiti/issues/36)), `scripts/verify-phase5-gate.sh` | None |
| [ADR-031](adr/031-quarantined-immutable-artifact-publication.md) | Quarantined immutable artifact publication | Phase 5 gate ([#36](https://github.com/petal-labs/tahiti/issues/36)), `scripts/verify-phase5-gate.sh` | None |
| [ADR-032](adr/032-isolated-browser-broker.md) | Isolated browser broker and encrypted browser profile | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium; profile storage on Kata ([#108](https://github.com/petal-labs/tahiti/issues/108), `runtime/evidence/azure-2026-11-25-profile-storage.json`) | R2 |
| [ADR-033](adr/033-redacted-accessibility-snapshots.md) | Redacted accessibility snapshots and lease-bound element IDs | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium | None |
| [ADR-034](adr/034-policy-guarded-browser-actions.md) | Policy-guarded browser navigation and actions | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium | None |
| [ADR-035](adr/035-browser-secret-autofill.md) | Broker-held browser credential autofill | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium | None |
| [ADR-036](adr/036-exclusive-browser-takeover.md) | Exclusive user/agent browser takeover | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium | None |
| [ADR-037](adr/037-quarantined-browser-downloads.md) | Quarantined browser downloads | Phase 6 gate ([#43](https://github.com/petal-labs/tahiti/issues/43)), `scripts/verify-phase6-gate.sh` against real Chromium | None |
| [ADR-038](adr/038-protocol-clients.md) | Versioned Go and Rust protocol clients | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh`; `Protocol interoperability` job | None |
| [ADR-039](adr/039-petalflow-lifecycle-nodes.md) | Deterministic PetalFlow sandbox lifecycle nodes | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh` | None |
| [ADR-040](adr/040-governed-computer-tools.md) | Governed PetalFlow exec and file tools | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh` | None |
| [ADR-041](adr/041-lease-fenced-durable-resume.md) | Lease-fenced durable resume | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh` | None |
| [ADR-042](adr/042-cortex-namespace-broker.md) | Cortex namespace authorization through a memory broker | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh` | None |
| [ADR-043](adr/043-telemetry-schema.md) | Tahiti telemetry schema v1 and PetalFlow trace mapping | Phase 7 gate ([#50](https://github.com/petal-labs/tahiti/issues/50)), `scripts/verify-phase7-gate.sh`; `tests/telemetry_contract.sh` | None |
| [ADR-044](adr/044-image-supply-chain-admission.md) | Image supply-chain admission and evidence | Supply-chain admission ([#51](https://github.com/petal-labs/tahiti/issues/51)); `tests/supply_chain_contract.sh`; `Supply-chain evidence` job | None |
| [ADR-045](adr/045-cross-tenant-red-team.md) | Automated cross-tenant red-team suite | Cross-tenant red team ([#53](https://github.com/petal-labs/tahiti/issues/53)); `Run cross-tenant red-team suite` step | None |
| [ADR-046](adr/046-failure-and-disaster-recovery.md) | Failure and disaster-recovery fault suite | Failure and recovery ([#54](https://github.com/petal-labs/tahiti/issues/54)); `Run failure and recovery suite` step | None |
| [ADR-047](adr/047-control-plane-service.md) | Control-plane service | Control-plane service ([#142](https://github.com/petal-labs/tahiti/issues/142)); `cargo test -p tahiti`; `tests/control_plane_contract.sh` | B8, R1 |
| [ADR-054](adr/054-otlp-log-exporter.md) | A non-blocking OTLP log exporter for Tahiti telemetry | OTLP exporter ([#157](https://github.com/petal-labs/tahiti/issues/157)); `cargo test -p tahiti-otlp --all-features`; `FAULT-TELEMETRY-001`; `tests/otlp_exporter_contract.sh`; `runtime/evidence/otlp-2026-11-20-log-exporter.json` | None |
| [ADR-055](adr/055-oci-attestation-source.md) | An OCI registry attestation source on Azure Container Registry | OCI attestation source ([#157](https://github.com/petal-labs/tahiti/issues/157)); `cargo test -p tahiti-oci --all-features`; `FAULT-REGISTRY-001`; `tests/oci_source_contract.sh`; `runtime/evidence/oci-2026-11-21-acr-attestation-source.json` | None |
| [ADR-057](adr/057-sandbox-workspace-mounts.md) | Sandboxes mount their workspace's persistent volume | Sandbox workspace mount ([#169](https://github.com/petal-labs/tahiti/issues/169)); `cargo test -p tahiti --test workspace_mounts`; `FAULT-STORAGE-003`; `tests/workspace_mount_contract.sh`; `runtime/evidence/azure-2026-11-21-workspace-mounts.json` | None |
| [ADR-058](adr/058-guest-helper-delivery.md) | Delivering the guest helper into a leased sandbox | Guest delivery ([#79](https://github.com/petal-labs/tahiti/issues/79)); `cargo test -p tahiti --test guest_delivery`; `cargo test -p tahiti-driver-k8s`; `tests/guest_delivery_contract.sh`; `tests/network_baseline_fixture.sh`; `live_guest.rs` on AKS with Kata (`runtime/evidence/azure-2026-11-22-guest-conformance.json`) | None |
| [ADR-059](adr/059-guest-egress-delivery.md) | Guest egress through the service's proxy | Guest egress ([#177](https://github.com/petal-labs/tahiti/issues/177)); `cargo test -p tahiti --test guest_egress`; `cargo test -p tahiti-egress --test guest_forwarder`; `cargo test -p tahiti-guest-channel --test guest_egress_credentials`; `tests/guest_egress_contract.sh`; `tests/network_baseline_fixture.sh`; `live_egress.rs` in `tahiti-client` on AKS with Kata (`runtime/evidence/azure-2026-11-23-guest-egress.json`) | None |
| [ADR-060](adr/060-sandbox-namespace-admission.md) | Admission of the service's objects in the sandbox namespace | Sandbox namespace admission ([#174](https://github.com/petal-labs/tahiti/issues/174)); `(cd tests/admission && go test ./...)`; `cargo test -p tahiti-driver-k8s`; `cargo test -p tahiti-azure-disk --all-features`; `tests/admission_policy_contract.sh`; `verify-default-install.sh`; live on AKS with Kata (`runtime/evidence/azure-2026-11-23-sandbox-admission.json`) | None |
| [ADR-061](adr/061-release-images-and-go-module.md) | Release images, the Go client module, and Sigstore | Release images and Go client ([#144](https://github.com/petal-labs/tahiti/issues/144)); `cargo test -p tahiti-supply-chain --test release_images`; `tests/release_images_contract.sh`; `tests/go_module_release_contract.sh`; `runtime/evidence/local-2026-11-23-release-images.json`; first release (`runtime/evidence/azure-2026-11-23-first-release.json`) | None |
| [ADR-062](adr/062-fenced-single-manager-state.md) | A fenced single manager with a rollback anchor | Fenced manager state ([#146](https://github.com/petal-labs/tahiti/issues/146)); `cargo test -p tahiti-manager --test state_fencing`; `cargo test -p tahiti-azure --features testing --test blob_state_anchor`; `cargo test -p tahiti --test startup`; `tests/manager_state_contract.sh` | R1 |
| [ADR-056](adr/056-azure-disk-workspace-volumes.md) | Customer-managed-key workspace volumes on Azure Disk CSI | Azure Disk volume backend ([#160](https://github.com/petal-labs/tahiti/issues/160)); `cargo test -p tahiti-azure-disk --all-features`; `FAULT-STORAGE-002`; `tests/azure_disk_backend_contract.sh`; `runtime/evidence/azure-2026-11-21-disk-volumes.json` | None |
| [ADR-053](adr/053-cortex-mcp-transport.md) | The Cortex MCP transport behind an authenticating proxy | Cortex transport ([#157](https://github.com/petal-labs/tahiti/issues/157)); `cargo test -p tahiti-cortex --all-features`; `FAULT-CORTEX-001`; `tests/cortex_transport_contract.sh`; `runtime/evidence/cortex-2026-11-20-mcp-transport.json` | None |
| [ADR-052](adr/052-github-app-connector.md) | GitHub App token resolution and the GitHub issues connector | OAuth resolver and connector ([#156](https://github.com/petal-labs/tahiti/issues/156)); `cargo test -p tahiti-github --all-features`; `FAULT-GITHUB-001`; `tests/github_connector_contract.sh`; `runtime/evidence/github-2026-11-20-app-connector.json` | None |
| [ADR-051](adr/051-azure-artifact-publication.md) | Artifact quarantine, Defender scanning, and publication in Azure | Artifact store and scanner ([#155](https://github.com/petal-labs/tahiti/issues/155)); `cargo test -p tahiti-azure --all-features`; `FAULT-ARTIFACT-001`; `tests/artifact_store_contract.sh`; `runtime/evidence/azure-2026-11-20-artifact-publication.json` | None |
| [ADR-050](adr/050-key-vault-key-providers.md) | Key Vault workspace and browser profile key providers | Key Vault keys ([#154](https://github.com/petal-labs/tahiti/issues/154)); `cargo test -p tahiti-azure --all-features`; `FAULT-KEY-002`; `tests/key_vault_contract.sh`; `runtime/evidence/azure-2026-11-20-key-vault.json` | None |
| [ADR-049](adr/049-append-only-external-audit.md) | Append-only external audit in Azure append blobs | Durable audit sinks ([#153](https://github.com/petal-labs/tahiti/issues/153)); `cargo test -p tahiti-azure --all-features`; `FAULT-AUDIT-002`; `tests/external_audit_contract.sh`; `runtime/evidence/azure-2026-11-20-external-audit.json` | None |
| [ADR-048](adr/048-azure-durable-state-stores.md) | Azure Blob compare-and-swap state stores | Durable CAS stores ([#152](https://github.com/petal-labs/tahiti/issues/152)); `cargo test -p tahiti-azure --all-features`; `FAULT-STATE-001`; `tests/azure_state_contract.sh`; `runtime/evidence/azure-2026-11-20-blob-state-stores.json` | None |

## Release gates

| Gate | Status | Evidence |
| --- | --- | --- |
| Phase 0 to Phase 7 exit gates | Closed: #7, #13, #19, #25, #31, #36, #43, #50 | `docs/phase1-exit-gate.md` through `docs/phase7-exit-gate.md`; CI gate jobs |
| Image integrity, provenance, and SBOM (TH-08.1) | Closed: #51 | `tests/supply_chain_contract.sh`; `Supply-chain evidence` job |
| Kata production profile (TH-08.2) | Closed: #52 | `runtime/evidence/azure-2026-11-19-kata-production.json` |
| Cross-tenant red team (TH-08.3) | Closed: #53 | `docs/security/red-team.md`; CI suite step |
| Failure and disaster recovery (TH-08.4) | Closed: #54 | `docs/recovery.md`; CI suite step |
| Capacity and performance (TH-08.5) | Closed: #55 | `docs/capacity-performance.md`; `runtime/evidence/azure-2026-11-19-capacity.json` |
| Control-plane service (TH-08.7) | Closed: #142 | ADR-047; `tests/control_plane_contract.sh`; `runtime/evidence/azure-2026-11-20-control-plane-service.json` |
| Production adapters (TH-08.8) | Closed: #143 | ADR-048 to ADR-057; the adapter evidence in `runtime/evidence/` dated 2026-11-20 and 2026-11-21; `tests/workspace_mount_contract.sh` |
| Release documentation and fresh-cluster validation (TH-08.6) | #56 | This document set; `runtime/evidence/azure-2026-11-20-fresh-install.json` |
| Phase 8 release gate and security sign-off | Open: #57 | Requires every row above, plus [`release-blockers.md`](release-blockers.md) resolved or accepted |

## Release policy

These release levels come from the project plan:

| Release | Scope |
| --- | --- |
| Alpha | Sandbox lifecycle, compute and file tools, enforced deny-all network (phases 0 to 2) |
| Private beta | Egress, brokered secrets, encrypted persistence, and integration (phases 3 to 5 and 7), without the browser |
| Browser beta | Phase 6, after all its negative tests pass |
| 1.0 candidate | Phase 8 complete, with no critical or high exploitable finding and no missing hard boundary |

The project makes no date commitments.
