# ADR-046: Failure and disaster-recovery fault suite

- Status: Accepted
- Date: 2026-11-19

## Context

Each component has tests for its own failures:

- the manager reloads state and resumes cleanup;
- the broker classifies retry safety (ADR-027);
- the volume and browser stores fail closed.

Nothing injects the faults operators actually face and follows recovery
across components to its end state:

- a lost node;
- a crashed manager;
- an outage of the connector, key manager, storage, or audit store;
- an expired lease;
- a revocation;
- an interrupted side effect.

Nothing checks that recovery never hands one tenant another's resources.
The threat model requires default-deny failure semantics and immutable
audit throughout recovery.

## Decision

### An in-process fault suite

The `tahiti-recovery` crate holds one scenario per fault. Each scenario:

1. injects the fault into the real components;
2. drives recovery;
3. asserts the documented end state.

The real components are the lease manager, with its file store for crash
scenarios; the Kubernetes driver; the broker authorizer, approval ledger,
revocation registry, and executor; the Cortex broker; and the workspace
volume manager.

Faults are injected only at the outermost dependencies:

- a failing cluster API;
- dropping and reopening the manager or the broker stores;
- the volume backend's and key provider's failure switches;
- a failing audit store;
- a connector that is down, or that acts and then loses its reply;
- the clock.

The suite reuses the red-team runner, fixtures, registry schema, and
hostile Kubernetes API. The runner is now generic over the area enum, so
each suite keeps its own closed set of areas. Every scenario is required,
and a skipped, timed-out, or crashed scenario fails the suite.

### Isolation and repeatability

Each scenario runs in both directions between the two fixtures. The faulted
fixture suffers the fault while the bystander keeps working, and the
bystander tries to exploit the recovery:

- claiming the stranded sandbox;
- attaching the volume;
- having its own grant disturbed.

Each scenario runs twice per direction on fresh components. Both runs must
reach identical end-state facts.

### Sandbox IDs stay reserved until cleanup

The suite found that acquiring a new lease on a released or expired sandbox
replaced its record and dropped the pending cleanup. A sandbox stranded on a
lost node kept running with no lease, reachable by no cleanup. Any tenant
could trigger this by leasing the same sandbox ID. Without the fix, four
scenarios fail: node loss, manager crash, audit outage, and lease expiry.

The manager now treats an ended lease whose sandbox is neither stopped nor
reaped as holding its ID. Every acquisition of that ID is a `conflict` until
reconciliation completes. Since #150, sandbox IDs are scoped to the owning
workspace, so the reservation, and the `conflict`, apply only within it. This enforces the invariant ADR-029 and ADR-041
already state: a new lease attaches the workspace only after the old compute
is reaped. Tests that re-leased immediately now reconcile first.

### Recovery point and time

RPO and RTO are documented as guarantees derived from the design, not
service-level targets, in `docs/recovery.md`:

- RPO is zero for committed lease, grant, revocation, and audit state.
- RTO for a lost sandbox is bounded by the remaining lease time, plus the
  reconcile interval for each attempt (up to three), plus driver delete
  time.

## Consequences

- A regression in any recovery path fails CI, naming the fault and the
  assertion. Each scenario runs as a step of the `Unit tests` job, under the
  ADR-010 layout rule.
- Releasing a sandbox and immediately leasing it again now waits for one
  reconciliation pass.
- A sandbox whose cleanup is exhausted stays reserved and needs an operator.
  Clearing its record has no command yet; the runbook documents the manual
  procedure.
- The suite exercises Tahiti's recovery logic against simulated
  infrastructure faults, not real hardware or network partitions.
