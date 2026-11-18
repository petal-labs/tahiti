# ADR-029: Safe workspace compute pause and resume

- Status: Accepted
- Date: 2026-11-17

## Context

A workspace volume outlives any one compute allocation, but an active compute
lease must not. Pause must revoke the old lease, persist intent across manager
restart, reclaim the old runtime, and retain workspace files. Resume must never
restore an expired credential or create a second writer while cleanup or a
competing resume is in progress.

ADR-006 requires resume to reauthorize. ADR-028 makes the encrypted workspace
volume independent from compute and gives its backend exclusive attachment
semantics. This decision connects those boundaries without storing credentials
or file content in manager state.

## Decision

### Persisted state machine

Each manager record has a validated compute state:

- `running`: the existing lease rules apply;
- `pausing`: the old lease is released and cleanup is durable but incomplete;
- `paused`: reconciliation proved the old compute was reaped or already absent.

Pause atomically persists `pausing` and releases the lease. All execution paths
already require `active_lease`, so the old lease becomes unusable before the
driver cleanup call. Reconciliation uses its existing UID-bound, retry-limited
cleanup contract and changes `pausing` to `paused` only after successful reap or
an already-absent observation. Manager restart resumes that durable work.

Persisted combinations that claim `paused` without a released lease, completed
cleanup, and a stopped sandbox are rejected when manager state is opened.

### Resume authorization and exclusivity

Resume accepts a new bounded `LeaseRequest`, but derives tenant, workspace, and
run ownership from a currently valid `AuthorizationContext`. The paused record
must belong to the same tenant/workspace; the run may change. Resume is denied
until cleanup is complete and never copies persisted credential or grant data.

The manager state lock serializes competing resumes. The first valid request
creates one active lease and resets compute state to `running`; a different
request conflicts. An exact retry of the winning lease returns the same lease
without extending it. Generic acquisition cannot replace a `pausing` or
`paused` record and therefore cannot bypass reauthorization.

### Audit, cancellation, and failure behavior

Pause and resume emit a bounded external authorization event before state
mutation. Audit failure leaves state unchanged. Cancellation is checked before
trusted time and again after audit. Persistence uses the existing atomic state
store; a failed save cannot commit the in-memory transition. These pre-commit
failures are safe to retry.

The cleanup driver may have partially reaped compute when it fails. That state
remains `pausing`; resume stays denied and deterministic reconciliation retries
the UID-bound cleanup. No caller assumes a failed cleanup left compute running
or stopped.

Audit and error surfaces contain bounded identifiers but no credentials,
workspace bytes, key references, or authorization tokens.

### Workspace files

The manager does not serialize volume content. After cleanup, a freshly
authorized trusted orchestrator idempotently detaches the old compute
attachment and attaches the same ADR-028 volume to the new lease identity. It
does not need to reuse the old run credential. The volume backend retains the
payload and permits only one attachment, so a stale attachment cannot read the
resumed workspace.

## Verification

Deterministic tests prove:

- pause survives manager restart and reconciliation reclaims old compute;
- the old lease fails immediately after pause and remains unusable after resume;
- expired and cross-workspace authorization cannot resume;
- generic acquisition and pre-cleanup resume cannot bypass the pause state;
- concurrent resumes yield exactly one active lease;
- exact pause and resume retries are idempotent;
- audit, cancellation, and persistence uncertainty leave the old state intact;
  and
- a workspace checksum survives old-compute detach and fresh-lease attachment.

## Consequences

Pause/resume is a control-plane state transition, not credential restoration.
Provider-specific compute creation and volume mount wiring remain orchestration
responsibilities, but they cannot start until the manager has authorized one
fresh lease and the volume backend has granted its exclusive attachment.
