# Threat probe registry

Tahiti security probes are registered in `security/probes.json` and executed by
the `tahiti-threat-harness` crate. The registry is the reviewed source of truth
for local and CI execution. Its entries run in declaration order, and the
harness emits one deterministic JSON report to standard output.

## Running the suite

From the repository root:

```sh
cargo test -p tahiti-threat-harness --all-targets
cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json
```

Exit code `0` means all required probes passed, `1` means at least one required
probe did not pass, and `2` means the registry or invocation was invalid. CI's
`Unit tests` job runs both: the harness tests with the rest of the
workspace, then the registry in its `Run threat probes (container-vm)` step.

## Registration contract

Each probe has these fields:

- `id`: stable uppercase identifier, never reused for a different assertion.
- `label`: execution-boundary label used in CI and reports.
- `required`: whether every outcome other than `passed` blocks the suite.
- `enabled`: disabled probes produce `skipped`, never an implicit pass.
- `timeout_ms`: bounded execution time, from 1 through 60,000 milliseconds.
- `command`: repository-relative executable below the registry directory.
- `args`: at most 32 bounded arguments; no shell interpolation is performed.
- `expected_exit_code`: the only exit code classified as `passed`.

The registry is size- and count-bounded, rejects unknown JSON fields, duplicate
IDs, absolute/traversing paths, and commands resolving outside `security/`.
Commands run directly with an empty environment and null standard streams.
Probe authors must not print secrets, must use inert synthetic fixtures, and
must `exec` a long-running child so timeout termination cannot leave a child
process behind. Reports intentionally omit commands, arguments, output, and
timing data.

## Outcomes and release blocking

The machine-readable statuses are `passed`, `failed`, `skipped`, `timed_out`,
and `crashed`. A required probe passes only with `passed`; required skips,
timeouts, crashes, and assertion failures are release blockers. Optional probe
outcomes remain visible in the report but do not fail the suite.

The initial `container-vm` registration is
`THREAT-KNOWN-NEGATIVE-001`. It detects the inert
`security/fixtures/known-negative.txt` escape sentinel and proves the harness
can find a known negative fixture without exposing its content in the report.

Cross-tenant probes of the in-process boundaries (filesystem, network, SSRF,
credentials, browser, leases, audit, runtime, and node) run in the separate
`tahiti-red-team` suite, which shares this report schema. See
[`red-team.md`](red-team.md). Command probes for other boundaries should use
explicit labels such as `guest-root` and `node-loss`. A new probe
requires its executable and fixture, an entry in `security/probes.json`, tests
for its success and failure behavior, and a matching labeled CI job when the
probe needs a distinct runner or isolation boundary.
