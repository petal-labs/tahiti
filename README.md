# Tahiti

Tahiti is a Rust workspace for a secure sandbox manager. The repository contains
the versioned control protocol, authenticated request identity boundary,
reusable threat probes, and runtime conformance tooling established during the
foundation phase.

## Prerequisites

Install [Rustup](https://rustup.rs/). Cargo automatically selects the pinned
toolchain from `rust-toolchain.toml`.
Protocol fixture development also requires the Go version pinned in
`.go-version`.

Install the pinned dependency-policy tool and advisory database:

```sh
cargo install cargo-deny --version 0.20.2 --locked
git clone https://github.com/RustSec/advisory-db.git .advisory-db/advisory-db-3157b0e258782691
git -C .advisory-db/advisory-db-3157b0e258782691 checkout 02e2517f457a359fc6d3440ea4560c8ea188fee8
cargo fetch --locked
cargo fetch --manifest-path tests/fixtures/vulnerable/Cargo.toml --locked
```

## Development checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo build --workspace --all-targets --all-features
./scripts/check-unsafe.sh
cargo deny --offline --locked --all-features check advisories bans licenses sources
./tests/bootstrap_contract.sh
./scripts/test-bootstrap-gates.sh
./tests/repository_policy_contract.sh
./tests/phase1_exit_gate_contract.sh
./scripts/verify-phase1-gate.sh
./tests/phase2_exit_gate_contract.sh
TAHITI_QUOTA_DIR=<small tmpfs> ./scripts/verify-phase2-gate.sh  # Linux only
./tests/network_baseline_contract.sh
./tests/egress_proxy_contract.sh
cargo test -p tahiti-egress --all-targets
sudo tests/network_baseline_fixture.sh target/debug/tahiti-egress-probe  # Linux only
./tests/phase3_exit_gate_contract.sh
./scripts/verify-phase3-gate.sh  # Linux, root or passwordless sudo
./tests/phase4_exit_gate_contract.sh
./scripts/verify-phase4-gate.sh
./tests/phase5_exit_gate_contract.sh
./scripts/verify-phase5-gate.sh
./tests/phase6_exit_gate_contract.sh
TAHITI_CHROMIUM=<absolute chromium binary> ./scripts/verify-phase6-gate.sh
./tests/phase7_exit_gate_contract.sh
./scripts/verify-phase7-gate.sh
./scripts/test-security-gates.sh unsafe
./scripts/test-security-gates.sh dependency
cargo test -p tahiti-protocol --test protocol_contract
cargo test -p tahiti-client --test conformance
cargo test -p tahiti --all-targets
./tests/control_plane_contract.sh
./tests/guest_delivery_contract.sh
./tests/guest_egress_contract.sh
./tests/admission_policy_contract.sh
(cd tests/admission && go vet ./... && go test ./...)
cargo test -p tahiti-auth --all-targets
cargo test -p tahiti-driver --all-targets
cargo test -p tahiti-manager --all-targets
cargo test -p tahiti-manager --test pause_resume
cargo test -p tahiti-workspace --all-targets
cargo test -p tahiti-browser --all-targets
TAHITI_REQUIRE_CHROMIUM=1 TAHITI_CHROMIUM=<absolute chromium binary> cargo test -p tahiti-browser --features test-fixtures --test chromium_live
TAHITI_REQUIRE_CHROMIUM=1 TAHITI_CHROMIUM=<absolute chromium binary> cargo test -p tahiti-browser --test navigation_live
TAHITI_REQUIRE_CHROMIUM=1 TAHITI_CHROMIUM=<absolute chromium binary> cargo test -p tahiti-browser --test autofill_live
TAHITI_REQUIRE_CHROMIUM=1 TAHITI_CHROMIUM=<absolute chromium binary> cargo test -p tahiti-browser --test takeover_live
TAHITI_REQUIRE_CHROMIUM=1 TAHITI_CHROMIUM=<absolute chromium binary> cargo test -p tahiti-browser --test downloads_live
cargo test -p tahiti-threat-harness --all-targets
cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json
./tests/red_team_contract.sh
cargo test -p tahiti-red-team --all-targets
cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json
./tests/recovery_contract.sh
cargo test -p tahiti-recovery --all-targets
cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json
cargo test -p tahiti-driver-k8s-spike --all-targets
./scripts/qualify-kata-profile.sh <exact-kube-context> <namespace> <probe image@sha256:...> <evidence.json>  # live Kata cluster only
./tests/capacity_contract.sh
./tests/release_docs_contract.sh
./scripts/verify-default-install.sh <exact-kube-context> <namespace> <production|development>  # live cluster only
cargo test -p tahiti-bench --all-targets
./scripts/benchmark-capacity.sh <exact-kube-context> <namespace> <workload image@sha256:...> <browser image@sha256:...> <azure region> <azure vm size> <evidence.json>  # live cluster only
(cd protocol/go && go generate ./... && go test ./...)
./tests/go_module_release_contract.sh
./tests/petalflow_lifecycle_contract.sh
./tests/petalflow_computer_contract.sh
(cd integrations/petalflow && go vet ./... && go test -race ./...)
./tests/cortex_namespace_contract.sh
cargo test -p tahiti-memory --all-targets
./tests/telemetry_contract.sh
cargo test -p tahiti-telemetry --all-targets
./tests/supply_chain_contract.sh
cargo test -p tahiti-supply-chain --all-targets
./scripts/install-supply-chain-tools.sh <tool dir>  # Linux x86_64 pins Trivy
PATH=<tool dir>/bin:$PATH ./scripts/supply-chain-evidence.sh <evidence dir outside the repo>
./tests/release_images_contract.sh
TAHITI_RELEASE_SIGNING_KEY_FILE=<seed file> ./scripts/release-images.sh release <registry> <policy revision> <out dir>  # release operators only
```

Bootstrap conventions are recorded in
[`docs/adr/001-bootstrap-conventions.md`](docs/adr/001-bootstrap-conventions.md).
Supply-chain and cache policy is recorded in
[`docs/adr/010-supply-chain-policy.md`](docs/adr/010-supply-chain-policy.md).
The public protocol and its format decision are documented in
[`protocol/README.md`](protocol/README.md) and
[`docs/adr/009-control-protocol.md`](docs/adr/009-control-protocol.md).
The Go and Rust protocol clients and their shared golden exchanges are
recorded in
[`docs/adr/038-protocol-clients.md`](docs/adr/038-protocol-clients.md).
PetalFlow sandbox lifecycle nodes, the run guard, and protocol 1.5's
`releaseSandbox` are recorded in
[`docs/adr/039-petalflow-lifecycle-nodes.md`](docs/adr/039-petalflow-lifecycle-nodes.md).
The `tahiti` control-plane service, its mutual-TLS identity, closed
configuration, audit-before-effect, guest delivery, and continuous
reconciliation are recorded in
[`docs/adr/047-control-plane-service.md`](docs/adr/047-control-plane-service.md).
Delivering the guest helper, its per-lease bundle, and the manager-to-guest
ingress into each leased sandbox are recorded in
[`docs/adr/058-guest-helper-delivery.md`](docs/adr/058-guest-helper-delivery.md).
Protocol 1.6's lease-fenced data plane, protocol 1.7's public lease renewal,
and the PetalFlow durable resume bridge are recorded in
[`docs/adr/041-lease-fenced-durable-resume.md`](docs/adr/041-lease-fenced-durable-resume.md).
The governed PetalFlow `computer` tool for exec and file operations is
recorded in
[`docs/adr/040-governed-computer-tools.md`](docs/adr/040-governed-computer-tools.md).
Identity- and lease-bound Cortex namespace authorization through a trusted
memory broker, with versioned namespace bindings, errors, and audit, is
recorded in
[`docs/adr/042-cortex-namespace-broker.md`](docs/adr/042-cortex-namespace-broker.md).
Tahiti telemetry schema v1, keyed and scoped references, the PetalFlow
OpenTelemetry trace mapping, audit-first Rust telemetry, and the sampling and
redaction rules are recorded in
[`docs/adr/043-telemetry-schema.md`](docs/adr/043-telemetry-schema.md).
Digest-pinned, signed, provenance-, SBOM-, and vulnerability-checked image
admission, revocation, and the CI SBOM and provenance evidence are recorded in
[`docs/adr/044-image-supply-chain-admission.md`](docs/adr/044-image-supply-chain-admission.md).
The enforced Kata production profile, its typed ADR-005 development
alternative, RuntimeClass handler preflight, runtime identity audit,
compatibility, upgrades, operating limits, and live qualification are in
[`docs/kata-production-profile.md`](docs/kata-production-profile.md).
Workload authentication and immutable authorization context decisions are in
[`docs/adr/002-workload-authentication.md`](docs/adr/002-workload-authentication.md)
and [`docs/adr/003-authorization-context.md`](docs/adr/003-authorization-context.md).
The runtime-neutral create/status/destroy boundary and deterministic fake are
documented in [`docs/sandbox-driver.md`](docs/sandbox-driver.md).
Persistent lifecycle state, exclusive lease ownership, and deterministic expiry
are documented in [`docs/manager-state.md`](docs/manager-state.md).
Threat probe registration and fail-closed outcome policy are documented in
[`docs/security/threat-probes.md`](docs/security/threat-probes.md) and
[`docs/adr/011-threat-probe-harness.md`](docs/adr/011-threat-probe-harness.md).
The automated cross-tenant red-team suite, its probes, and its injected-
vulnerability proof are documented in
[`docs/security/red-team.md`](docs/security/red-team.md) and
[`docs/adr/045-cross-tenant-red-team.md`](docs/adr/045-cross-tenant-red-team.md).
Installing and validating a cluster from scratch is in
[`docs/install.md`](docs/install.md). Supported versions, every configuration
surface and its bounds, versioned API contracts, operator runbooks, the
release checklist, open release blockers, and the threat model are in
[`docs/compatibility.md`](docs/compatibility.md),
[`docs/configuration.md`](docs/configuration.md),
[`docs/api-contracts.md`](docs/api-contracts.md),
[`docs/operations.md`](docs/operations.md),
[`docs/release-checklist.md`](docs/release-checklist.md),
[`docs/release-blockers.md`](docs/release-blockers.md), and
[`docs/security/threat-model.md`](docs/security/threat-model.md).
Capacity and performance results for both runtime profiles, their mapping to
ADR-005, and operational thresholds are in
[`docs/capacity-performance.md`](docs/capacity-performance.md).
Fault injection, documented recovery states, operator actions, and the derived
RPO/RTO are in [`docs/recovery.md`](docs/recovery.md) and
[`docs/adr/046-failure-and-disaster-recovery.md`](docs/adr/046-failure-and-disaster-recovery.md).
Runtime conformance and the fail-closed Kata default are documented in
[`docs/runtime-feasibility.md`](docs/runtime-feasibility.md) and
[`docs/adr/005-runtime-selection.md`](docs/adr/005-runtime-selection.md).
The reproducible lifecycle and security-negative Phase 1 exit evidence is in
[`docs/phase1-exit-gate.md`](docs/phase1-exit-gate.md).
The Phase 2 exec, file, and isolation exit evidence is in
[`docs/phase2-exit-gate.md`](docs/phase2-exit-gate.md).
The node-enforced deny-all network baseline is documented in
[`docs/network-baseline.md`](docs/network-baseline.md) and
[`docs/adr/018-node-network-baseline.md`](docs/adr/018-node-network-baseline.md).
The authenticated, lease-bound egress proxy is documented in
[`docs/egress-proxy.md`](docs/egress-proxy.md) and
[`docs/adr/019-egress-proxy-identity.md`](docs/adr/019-egress-proxy-identity.md).
Proxy-side DNS resolution, unsafe-address blocking, and address pinning are
recorded in [`docs/adr/020-egress-dns-and-ip-controls.md`](docs/adr/020-egress-dns-and-ip-controls.md).
In-tunnel HTTP interception, redirect revalidation, and protocol limits are
recorded in [`docs/adr/021-egress-redirects-and-protocols.md`](docs/adr/021-egress-redirects-and-protocols.md).
Per-workspace egress budgets and request audit are recorded in
[`docs/adr/022-egress-accounting-and-quotas.md`](docs/adr/022-egress-accounting-and-quotas.md).
The end-to-end Phase 3 mediation evidence is in
[`docs/phase3-exit-gate.md`](docs/phase3-exit-gate.md).
Opaque, tenant-scoped credential references and their metadata-only schema are
recorded in
[`docs/adr/023-opaque-credential-references.md`](docs/adr/023-opaque-credential-references.md).
Exact identity, lease, connection, connector, action, resource, and destination
authorization for trusted brokers is recorded in
[`docs/adr/024-broker-action-authorization.md`](docs/adr/024-broker-action-authorization.md).
Short-lived OAuth token resolution, trusted connector execution, bounded response
projection, and retry-safe failure classification are recorded in
[`docs/adr/025-broker-internal-oauth-execution.md`](docs/adr/025-broker-internal-oauth-execution.md).
Exact action, destination, normalized argument/body digest, expiry, and use-count
approval binding is recorded in
[`docs/adr/026-exact-action-approval-grants.md`](docs/adr/026-exact-action-approval-grants.md).
Immediate durable connector/grant revocation and explicit fail-closed retry
semantics are recorded in
[`docs/adr/027-broker-revocation-and-failure-semantics.md`](docs/adr/027-broker-revocation-and-failure-semantics.md).
The reproducible end-to-end Phase 4 broker security evidence is in
[`docs/phase4-exit-gate.md`](docs/phase4-exit-gate.md); run it with
`./scripts/verify-phase4-gate.sh`.
Per-workspace encrypted volume identity, opaque key references, exclusive
attachment, and fail-closed audit semantics are recorded in
[`docs/adr/028-encrypted-workspace-volumes.md`](docs/adr/028-encrypted-workspace-volumes.md).
Persisted pause state, compute reclamation, and fresh-authorization resume
semantics are recorded in
[`docs/adr/029-safe-workspace-pause-resume.md`](docs/adr/029-safe-workspace-pause-resume.md).
Strict, authenticated disk-only snapshot manifests and secret-free restore
semantics are recorded in
[`docs/adr/030-secret-free-disk-snapshot-manifests.md`](docs/adr/030-secret-free-disk-snapshot-manifests.md).
Descriptor-relative quarantine, exact-byte malware scanning, and immutable
checksum-addressed artifact publication are recorded in
[`docs/adr/031-quarantined-immutable-artifact-publication.md`](docs/adr/031-quarantined-immutable-artifact-publication.md).
The reproducible Phase 5 durable workspace, restore, and artifact evidence is
in [`docs/phase5-exit-gate.md`](docs/phase5-exit-gate.md); run it with
`./scripts/verify-phase5-gate.sh`.
The out-of-process Chromium broker, pipe-only CDP, authenticated typed browser
API, independently encrypted profile lifecycle, and DG-03 benchmark plan are
recorded in
[`docs/adr/032-isolated-browser-broker.md`](docs/adr/032-isolated-browser-broker.md).
Allowlist-redacted, size-bounded accessibility snapshots and short-lived
element IDs bound to session, sandbox lease, and page document are recorded in
[`docs/adr/033-redacted-accessibility-snapshots.md`](docs/adr/033-redacted-accessibility-snapshots.md).
Typed navigate, click, type, and select actions over a per-session egress
bridge into the lease-bound egress proxy, with same-origin navigation scope
and paused-popup containment, are recorded in
[`docs/adr/034-policy-guarded-browser-actions.md`](docs/adr/034-policy-guarded-browser-actions.md).
Broker-held credential autofill through the Phase 4 authorization, approval,
and revocation pipeline, with origin, field, and page binding and no browser
credential saving, is recorded in
[`docs/adr/035-browser-secret-autofill.md`](docs/adr/035-browser-secret-autofill.md).
Policy-bound, exclusive, expiring user takeover of a browser session, with
epoch-invalidated element IDs and audited transfers, is recorded in
[`docs/adr/036-exclusive-browser-takeover.md`](docs/adr/036-exclusive-browser-takeover.md).
Origin- and size-gated browser downloads into a broker-only quarantine,
published only as scanned, immutable, checksum-addressed artifacts, are
recorded in
[`docs/adr/037-quarantined-browser-downloads.md`](docs/adr/037-quarantined-browser-downloads.md).
The reproducible Phase 6 authenticated-browser, profile isolation, and
measured overhead evidence is in
[`docs/phase6-exit-gate.md`](docs/phase6-exit-gate.md); run it with
`TAHITI_CHROMIUM=<absolute chromium binary> ./scripts/verify-phase6-gate.sh`.
The reproducible Phase 7 end-to-end PetalFlow workflow, with crash recovery,
namespace isolation, cleanup, and telemetry correlation, is in
[`docs/phase7-exit-gate.md`](docs/phase7-exit-gate.md); run it with
`./scripts/verify-phase7-gate.sh`.
