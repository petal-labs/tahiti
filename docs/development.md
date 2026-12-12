# Development and Verification Checks

Use this guide to set up local tools and run all workspace checks, contract scripts, and security gates.

## Prerequisites

Install these tools before you run checks:

- **Rustup** — Cargo automatically selects the pinned Rust version from `rust-toolchain.toml`.
- **Go** — Install the version pinned in `.go-version` to run Kubernetes admission tests.
- **`cargo-deny` and RustSec advisory database:**

```sh
cargo install cargo-deny --version 0.20.2 --locked
git clone https://github.com/RustSec/advisory-db.git .advisory-db/advisory-db-3157b0e258782691
git -C .advisory-db/advisory-db-3157b0e258782691 checkout 02e2517f457a359fc6d3440ea4560c8ea188fee8
cargo fetch --locked
cargo fetch --manifest-path tests/fixtures/vulnerable/Cargo.toml --locked
```

## Workspace Checks

Run format, lint, test, build, unsafe code, and dependency checks from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo build --workspace --all-targets --all-features
./scripts/check-unsafe.sh
./scripts/check-tls-features.sh
cargo deny --offline --locked --all-features check advisories bans licenses sources
```

## Contract Scripts and Admission Tests

Run the repository contract scripts and the Kubernetes admission policy harness:

```sh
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
./tests/tls_policy_contract.sh
(cd tests/admission && go vet ./... && go test ./...)
```

## Security Exit Gates

Run the deterministic security gates and negative policy checks:

```sh
./tests/phase1_exit_gate_contract.sh
./scripts/verify-phase1-gate.sh
./tests/phase2_exit_gate_contract.sh
TAHITI_QUOTA_DIR=<small tmpfs> ./scripts/verify-phase2-gate.sh  # Linux only
./tests/phase3_exit_gate_contract.sh
./scripts/verify-phase3-gate.sh  # Linux, root or passwordless sudo
./scripts/test-security-gates.sh unsafe
./scripts/test-security-gates.sh dependency
```
