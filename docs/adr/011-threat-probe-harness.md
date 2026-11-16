# ADR-011: Reusable threat probe harness

- Status: Accepted
- Date: 2026-11-15

## Context

Tahiti needs repeatable evidence that container and VM security boundaries
reject known attacks. Ad hoc scripts do not provide stable identifiers,
machine-readable outcomes, bounded execution, or a fail-closed policy for
probes that never ran.

## Decision

- Maintain a closed, bounded JSON probe registry under `security/` and execute
  it with a small Rust harness.
- Invoke registered executables directly without a shell, clear their
  environment, discard their standard streams, constrain command paths to the
  registry tree, and enforce per-probe timeouts.
- Emit deterministic JSON containing only suite metadata, stable probe IDs,
  labels, required flags, and statuses. Do not expose commands, arguments,
  probe output, fixture content, or environment values.
- Treat every non-passing outcome from a required probe—including skipped,
  timed out, and crashed—as a suite failure. Invalid registries fail separately
  with a sanitized error and exit code.
- Give each execution boundary an explicit registry label and CI job name. The
  first boundary is `container-vm`; future boundaries get separate jobs when
  they require different isolation or runners.

## Consequences

Probe evidence is reproducible locally and in CI, and required work cannot be
silently skipped. Probe programs must be self-contained, secret-free, and
responsible for replacing themselves with long-running child workloads. More
specialized guest, network, tenant, credential, lease, browser, and node-loss
probes can reuse the report and policy contract while supplying their own
isolated runners.
