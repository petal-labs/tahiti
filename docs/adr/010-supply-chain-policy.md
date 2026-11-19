# ADR-010: Supply-chain and CI policy

- Status: Accepted
- Date: 2026-11-15
- Amended: 2026-11-19 (supply-chain evidence, ADR-044)

## Context

Tahiti's build consumes toolchains, actions, registries, packages, and the
RustSec advisory database. Mutable or implicitly trusted inputs would make CI
results difficult to reproduce and could weaken the repository's security
boundary. Cached output must never replace a required verification command.

## Decision

- Pin the Rust toolchain, CI actions, cargo-deny release, and RustSec advisory
  database revision. Run cargo-deny 0.20.2 with its published lockfile. Pin Go
  tools and modules with `go.mod` and verify their checksums with `go.sum`.
- Allow packages only from crates.io by default. Deny unknown registries, Git
  sources, wildcard dependencies, known advisories, and yanked packages.
- Use a reviewed license allowlist in `deny.toml`. Changes to it require review.
  The Kubernetes client graph additionally permits Apache-2.0 with LLVM
  exception for build tooling and CDLA-Permissive-2.0 for public root
  certificate data; neither permits a copyleft dependency to enter the graph.
- Fetch locked dependencies before running cargo-deny offline against the
  pinned advisory database.
- Forbid unsafe Rust through both the workspace lint and a CI-wide
  `-Funsafe-code` compiler flag, so a crate cannot opt out by omitting inherited
  workspace lints.
- Cache only Cargo registry and Git downloads, never compiled output. Keys
  include the operating system, architecture, CI job, pinned toolchain, and
  lockfile. Every required command still runs on a cache hit, and partial
  restore keys are prohibited.
- Do not print environments. Expected-failure fixture output is captured in
  an ephemeral directory and removed after each test.
- Upload exactly one CI artifact: the supply-chain evidence from
  `scripts/supply-chain-evidence.sh`, kept for 90 days. It holds the
  following, all written outside the checkout:
  - CycloneDX SBOMs;
  - the image vulnerability report;
  - the built probe image;
  - a checksum manifest.

  No other upload is allowed. The tools that produce it are pinned:
  - cargo-cyclonedx 0.5.9;
  - cyclonedx-gomod v1.12.0;
  - Trivy 0.76.2, whose release archive is verified against a recorded
    checksum.
- Workflow permissions are read-only. Only the attestation job, which runs on
  pushes to `main`, may request `id-token` and `attestations` write, to record
  GitHub build-provenance and SBOM attestations for that evidence (ADR-044).

## Consequences

Advisory database updates and dependency-policy tool upgrades are explicit,
reviewable repository changes. Adding a Git dependency, registry, license, or
unsafe implementation requires a separate policy decision. Cache corruption
can cause a job failure but cannot turn a required check into a pass.

