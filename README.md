# Tahiti

Tahiti is a cloud-agnostic, high-assurance Rust workspace for a secure AI agent
sandbox built on Kubernetes and Kata Containers.

## Core Workspace

| Crate | Responsibility |
| --- | --- |
| `tahiti` | Control-plane daemon (`tahiti --config <path>`): mTLS SPIFFE auth, digest-pinned `allowed_images`, structured JSON logging, lease lifecycle, guest delivery, and egress proxy |
| `tahiti-protocol` | Versioned OpenAPI 3.0.3 models and strict closed validation (`protocol/openapi.yaml`, v1.8.0) |
| `tahiti-auth` | Authenticated workload identity and immutable `AuthorizationContext` |
| `tahiti-driver` | Runtime-neutral `SandboxDriver` trait and deterministic fake |
| `tahiti-driver-k8s` | Hardened Kubernetes Agent Sandbox driver (Kata production default) |
| `tahiti-manager` | Persistent exclusive lease ownership, idempotency, pause/resume, and orphan reaping |
| `tahiti-guest-channel` | Per-lease mTLS guest channel and unprivileged `tahiti-guest` binary (`argv` exec, budgets, confined reads, atomic writes) |
| `tahiti-egress` | Lease-authenticated, SSRF-safe outbound egress proxy and `tahiti-egress-probe` |
| `tahiti-workspace` | Pluggable encrypted workspace volume ownership and attachment boundary |

### Companion Repositories

Protocol clients, browser isolation, and cloud-specific adapters live in
dedicated repositories under `petal-labs`:

- **Protocol clients** (validated against `protocol/openapi.yaml` and `protocol/fixtures/http/`):
  - `petal-labs/tahiti-client-rust`
  - `petal-labs/tahiti-client-go` (includes the PetalFlow integration)
  - `petal-labs/tahiti-client-ts`
  - `petal-labs/tahiti-client-python`
- **Standalone / cloud-specific extensions:**
  - `petal-labs/tahiti-browser` — isolated Chromium broker
  - `petal-labs/tahiti-azure` — Azure Key Vault, Blob, and Disk CSI adapters

## Prerequisites

Install [Rustup](https://rustup.rs/). Cargo automatically selects the pinned
toolchain from `rust-toolchain.toml`. Admission policy tests also use the Go
version pinned in `.go-version`.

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
./tests/protocol_schema_contract.sh
./tests/auth_policy_contract.sh
./tests/sandbox_driver_contract.sh
./tests/manager_state_contract.sh
./tests/kubernetes_driver_contract.sh
./tests/guest_channel_contract.sh
./tests/egress_proxy_contract.sh
./tests/network_baseline_contract.sh
./tests/control_plane_contract.sh
./tests/guest_delivery_contract.sh
./tests/guest_egress_contract.sh
./tests/admission_policy_contract.sh
./tests/helm_chart_contract.sh
(cd tests/admission && go vet ./... && go test ./...)
./tests/phase1_exit_gate_contract.sh
./scripts/verify-phase1-gate.sh
./tests/phase2_exit_gate_contract.sh
TAHITI_QUOTA_DIR=<small tmpfs> ./scripts/verify-phase2-gate.sh  # Linux only
./tests/phase3_exit_gate_contract.sh
./scripts/verify-phase3-gate.sh  # Linux, root or passwordless sudo
./scripts/test-security-gates.sh unsafe
./scripts/test-security-gates.sh dependency
```

## Quickstart & Deployment

- **5-minute local dev (no cloud credentials):** `./scripts/dev-up.sh` — see [`docs/quickstart.md`](docs/quickstart.md)
- **Preflight diagnostics:** `tahiti doctor --config <path> [--offline] [--json]`
- **Cloud-agnostic Kubernetes deployment:** `helm upgrade --install tahiti deploy/helm/tahiti -n tahiti-system -f values.yaml` — see [`deploy/helm/tahiti/README.md`](deploy/helm/tahiti/README.md)
- **Live policy reload (no restart):** send `SIGHUP` after updating identities, `allowed_images`, or egress rules in `config.json`

## Architecture & Documentation

- Protocol contract: [`protocol/README.md`](protocol/README.md), [`protocol/openapi.yaml`](protocol/openapi.yaml), [`docs/adr/009-control-protocol.md`](docs/adr/009-control-protocol.md)
- Control-plane service: [`docs/adr/047-control-plane-service.md`](docs/adr/047-control-plane-service.md), [`docs/quickstart.md`](docs/quickstart.md), [`docs/install.md`](docs/install.md), [`docs/configuration.md`](docs/configuration.md)
- Isolation & network security: [`docs/adr/005-runtime-selection.md`](docs/adr/005-runtime-selection.md), [`docs/kata-production-profile.md`](docs/kata-production-profile.md), [`docs/adr/018-node-network-baseline.md`](docs/adr/018-node-network-baseline.md), [`docs/adr/058-guest-helper-delivery.md`](docs/adr/058-guest-helper-delivery.md), [`docs/adr/059-guest-egress-delivery.md`](docs/adr/059-guest-egress-delivery.md), [`docs/adr/060-sandbox-namespace-admission.md`](docs/adr/060-sandbox-namespace-admission.md)
- Operations & recovery: [`docs/operations.md`](docs/operations.md), [`docs/recovery.md`](docs/recovery.md), [`docs/security/threat-model.md`](docs/security/threat-model.md)
