# ADR-010: Supply-chain and CI policy

- Status: Accepted
- Date: 2026-11-15
- Amended: 2026-11-19 (supply-chain evidence, ADR-044; CI job layout)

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
- **Job layout.** Every crate's tests run once, in the workspace-wide
  `Unit tests` job, and every contract script runs in the contract job. A
  separate job is justified only when a check needs something that job does
  not have:
  - root, a tmpfs quota, `nftables`, or real Chromium;
  - Go;
  - an exit gate's exact-name test selection;
  - supply-chain evidence or signing.

  Per-crate jobs that only rerun `cargo test -p <crate>` are not added.
- Do not print environments. Expected-failure fixture output is captured in
  an ephemeral directory and removed after each test.
- Upload exactly two CI artifacts, each kept for 90 days:
  - the supply-chain evidence from `scripts/supply-chain-evidence.sh`;
  - its signed provenance.

  The evidence It holds the
  following, all written outside the checkout:
  - CycloneDX SBOMs;
  - the image vulnerability report;
  - the built probe image;
  - a checksum manifest.

  No other upload is allowed. The tools that produce the evidence are
  pinned:
  - cargo-cyclonedx 0.5.9;
  - cyclonedx-gomod v1.12.0;
  - Trivy 0.76.2, whose release archive is verified against a recorded
    checksum.
- Workflow permissions are read-only, and no job requests a write.
- **One secret.** The workflow reads exactly one secret,
  `TAHITI_PROVENANCE_SIGNING_KEY`, in one step of the main-only provenance
  job. That step signs SLSA provenance for the evidence (ADR-044). The key's
  public half is committed in `security/provenance/ci-signing-key.json`.
  The signing tool refuses any other key and never prints it.
- **No compiling with the key.** The tool is built in an earlier step that
  has no secret. Only the prebuilt binary runs with the key, so no build
  script or dependency compile ever sees it.
- **Why not GitHub attestations.** They are not available for this private
  repository on its current plan.

## Consequences

Advisory database updates and dependency-policy tool upgrades are explicit,
reviewable repository changes. Adding a Git dependency, registry, license, or
unsafe implementation requires a separate policy decision. Cache corruption
can cause a job failure but cannot turn a required check into a pass.

