# Contributing to Tahiti

Thank you for your interest in Tahiti. This guide explains how to set up your environment, make changes, and open a pull request.

## Code of Conduct

Follow the rules in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all issues, pull requests, and discussions.

## Prerequisites

Install these tools before you start:

- **Rustup** — Cargo selects the pinned Rust toolchain from `rust-toolchain.toml`.
- **Go** — Use the version pinned in `.go-version` to run Kubernetes admission tests.
- **`cargo-deny`** — Install the pinned dependency policy tool and RustSec database:

```sh
cargo install cargo-deny --version 0.20.2 --locked
git clone https://github.com/RustSec/advisory-db.git .advisory-db/advisory-db-3157b0e258782691
git -C .advisory-db/advisory-db-3157b0e258782691 checkout 02e2517f457a359fc6d3440ea4560c8ea188fee8
cargo fetch --locked
cargo fetch --manifest-path tests/fixtures/vulnerable/Cargo.toml --locked
```

## Workflow

1. Create a branch from `main`.
   - New feature: `feature/<short-name>`
   - Bug fix: `fix/<short-name>`
   - Documentation: `docs/<short-name>`
2. Make small, focused commits with clear messages, such as `feat(manager): ...` or `fix(egress): ...`.
3. Run all checks that cover your change before you push.
4. Open a pull request against `main` and wait for CI checks to pass.

## Security Coding Rules

Tahiti runs untrusted code in sandboxes. Every pull request must follow these rules:

- **No `unsafe` Rust.** The workspace sets `unsafe_code = "forbid"`.
- **Fail closed.** Reject unknown fields, invalid inputs, missing credentials, and audit errors.
- **Keep schemas closed.** Use `#[serde(deny_unknown_fields)]` on every external request and configuration struct.
- **Do not log secrets or guest data.** Redact payloads, paths, tokens, and guest output from logs and error messages.
- **Pin images by digest.** Never allow mutable image tags in runtime configuration or manifests.

## Checks

Run these commands from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
./scripts/check-unsafe.sh
cargo deny --offline --locked --all-features check advisories bans licenses sources
```

Run the contract scripts and Go admission tests when you change configuration, deployment manifests, or security boundaries:

```sh
./tests/bootstrap_contract.sh
./tests/protocol_schema_contract.sh
./tests/control_plane_contract.sh
./tests/helm_chart_contract.sh
(cd tests/admission && go vet ./... && go test ./...)
```

See [`docs/development.md`](docs/development.md) for the complete list of security gates and contract scripts.

## Protocol Changes

The HTTP protocol lives in [`protocol/openapi.yaml`](protocol/openapi.yaml) and [`protocol/fixtures/`](protocol/fixtures/).

When you change the protocol:

1. Update `crates/tahiti-protocol` and `protocol/openapi.yaml`.
2. Add or update golden JSON and HTTP fixtures in `protocol/fixtures/`.
3. Keep backward compatibility for earlier `1.x` minor versions.
4. Sync the companion client repositories (`tahiti-client-rust`, `tahiti-client-go`, `tahiti-client-ts`, `tahiti-client-python`) after the protocol change merges.

## License

By contributing to Tahiti, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE).
