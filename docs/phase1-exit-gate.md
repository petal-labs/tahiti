# Phase 1 exit gate

Phase 1 is complete only when the deterministic gate below passes. The gate
uses the in-memory Kubernetes API boundary, so it is reproducible without a
cluster and runs before guest execution is introduced.

## Reproduction

Run from the repository root:

```sh
./tests/phase1_exit_gate_contract.sh
./scripts/verify-phase1-gate.sh
```

The dedicated `Phase 1 exit gate` CI job runs the same commands. Any selected
test failure blocks the gate.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Runtime-neutral lifecycle contract | [#8](https://github.com/petal-labs/tahiti/issues/8) | [PR #66](https://github.com/petal-labs/tahiti/pull/66) |
| Hardened Kubernetes driver | [#9](https://github.com/petal-labs/tahiti/issues/9) | [PR #67](https://github.com/petal-labs/tahiti/pull/67) |
| Durable manager and exclusive leases | [#10](https://github.com/petal-labs/tahiti/issues/10) | [PR #68](https://github.com/petal-labs/tahiti/pull/68) |
| Idempotent acquisition | [#11](https://github.com/petal-labs/tahiti/issues/11) | [PR #69](https://github.com/petal-labs/tahiti/pull/69) |
| Crash reconciliation and orphan cleanup | [#12](https://github.com/petal-labs/tahiti/issues/12) | [PR #70](https://github.com/petal-labs/tahiti/pull/70) |

## Exact gate tests

The lifecycle path is exercised by
`phase_one_gate_releases_and_reaps_after_manager_restart`: it acquires an
exclusive lease, creates and observes a leased sandbox, releases ownership,
restarts the manager from persisted state, and reaps the exact Kubernetes UID.
`destroy_checks_ownership_and_deletes_only_the_exact_resource` verifies direct,
idempotent destruction. `repeating_the_same_request_returns_the_same_lease`
verifies acquisition replay.

The required negative and boundary evidence is:

- `cross_workspace_and_stale_observations_cannot_delete` — a different
  workspace and a stale UID cannot delete a resource.
- `stale_lease_and_invalid_transition_are_rejected_without_mutation` — stale
  lease actions fail without changing durable state.
- `vetted_template_is_hardened_owned_and_pinned_to_kata` and
  `image_text_cannot_inject_pod_fields` — privileged template injection cannot
  weaken the rendered pod.
- `status_never_reports_ready_after_runtime_is_weakened` — runtime downgrade
  fails closed.
- `trait_exposes_only_lifecycle_operations` — the public Phase 1 driver exposes
  create, status, and destroy only. No shell, file, or network capability is
  available to a caller.

These are deterministic unit/integration gates. Live-cluster conformance remains
separate and explicitly opt-in because it requires a configured Kubernetes
namespace and image.
