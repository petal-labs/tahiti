# ADR-001: Rust workspace bootstrap conventions

- Status: Accepted
- Date: 2026-11-15

## Context

Tahiti needs a small, reproducible foundation that can accept planned crates
without committing to product behavior. The foundation must compile on Linux
amd64 and make formatting, linting, tests, and builds mandatory in CI.

## Decision

- Use a Cargo workspace with resolver version 3 and Rust edition 2024.
- Pin Rust 1.100.0, including Rustfmt and Clippy, in `rust-toolchain.toml`.
- Keep deployable binaries under `crates/`; the initial member is `tahiti`.
- Forbid unsafe Rust workspace-wide. Deny Clippy's `all` and `pedantic` groups.
- Commit `Cargo.lock` because the workspace produces applications.
- Run independent CI jobs for the bootstrap contract, formatting, linting,
  tests, and builds on Linux amd64.
- Pin every third-party action to a full commit SHA and grant read-only contents
  permission unless a later, reviewed capability needs more.

## Consequences

New crates inherit the toolchain, package metadata, and lint policy. A future
toolchain upgrade is an explicit repository change. Product behavior and new
dependencies remain outside this bootstrap decision.

