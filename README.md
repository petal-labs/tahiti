# Tahiti

Tahiti is a Rust workspace. The repository currently contains only the minimal
bootstrap binary and its build-quality gates; product behavior will be added in
later changes.

## Prerequisites

Install [Rustup](https://rustup.rs/). Cargo automatically selects the pinned
toolchain from `rust-toolchain.toml`.

## Development checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo build --workspace --all-targets --all-features
./tests/bootstrap_contract.sh
./scripts/test-bootstrap-gates.sh
```

Bootstrap conventions are recorded in
[`docs/adr/001-bootstrap-conventions.md`](docs/adr/001-bootstrap-conventions.md).
