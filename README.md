# Tahiti

Tahiti is a Rust workspace. The repository currently contains only the minimal
bootstrap binary and its build-quality gates; product behavior will be added in
later changes.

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
./scripts/test-security-gates.sh unsafe
./scripts/test-security-gates.sh dependency
cargo test -p tahiti-protocol --test protocol_contract
cargo test -p tahiti-auth --all-targets
cargo test -p tahiti-threat-harness --all-targets
cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json
cargo test -p tahiti-driver-k8s-spike --all-targets
./tests/phase0_gate_contract.sh
cargo test -p tahiti-phase0-gate --all-targets
cargo run --quiet -p tahiti-phase0-gate --bin phase0-gate -- phase0/evidence.json .
(cd protocol/go && go generate ./... && go test ./...)
```

Bootstrap conventions are recorded in
[`docs/adr/001-bootstrap-conventions.md`](docs/adr/001-bootstrap-conventions.md).
Supply-chain and cache policy is recorded in
[`docs/adr/010-supply-chain-policy.md`](docs/adr/010-supply-chain-policy.md).
The public protocol and its format decision are documented in
[`protocol/README.md`](protocol/README.md) and
[`docs/adr/009-control-protocol.md`](docs/adr/009-control-protocol.md).
Workload authentication and immutable authorization context decisions are in
[`docs/adr/002-workload-authentication.md`](docs/adr/002-workload-authentication.md)
and [`docs/adr/003-authorization-context.md`](docs/adr/003-authorization-context.md).
Threat probe registration and fail-closed outcome policy are documented in
[`docs/security/threat-probes.md`](docs/security/threat-probes.md) and
[`docs/adr/011-threat-probe-harness.md`](docs/adr/011-threat-probe-harness.md).
Runtime conformance and the fail-closed Kata default are documented in
[`docs/runtime-feasibility.md`](docs/runtime-feasibility.md) and
[`docs/adr/005-runtime-selection.md`](docs/adr/005-runtime-selection.md).
The reproducible foundation gate and its committed evidence are documented in
[`docs/phase0-exit-gate.md`](docs/phase0-exit-gate.md). Phase 1 work starts only
after the `Phase 0 exit gate` CI job passes.
