# Persistent manager state and leases

The `tahiti-manager` crate owns the durable sandbox lifecycle and lease boundary.
Every mutation is authorized with the immutable tenant, workspace, and run from
`AuthorizationContext`, plus the currently active lease identifier. The manager
returns the same unavailable response for absent and cross-workspace records and
never includes identifiers in errors or debug-formatted audit data.

Sandbox identifiers are chosen by clients and belong to the claiming tenant
and workspace. The manager keys each record by owning tenant, workspace, and
sandbox identifier, so two workspaces can hold sandboxes with the same
identifier at once. A claim's answer never depends on another workspace's
sandboxes, so it reveals nothing about them. Lease identifiers stay globally
unique.

An acquisition creates a `pending` sandbox record with one active lease. Renew
extends expiry from the current trusted clock, release makes the lease stale,
and an expiry sweep durably marks every lease whose deadline is at or before the
clock value. A released or expired sandbox may receive a new, globally unused
lease identifier only after reconciliation has reaped it. Until then, every
acquisition of that sandbox identifier in its workspace is a conflict. Replacing
the record earlier would drop its pending cleanup and leave the old sandbox
running with no lease. Old lease identifiers cannot mutate replacement records.

The file store bounds snapshots to 1 MiB, decodes a closed versioned schema, and
atomically replaces the previous snapshot only after flushing the new file. A
malformed, oversized, unknown-version, or unavailable state fails closed. The
current schema is version 3, which adds a commit `generation`. A version-2
snapshot opens at generation 0. A version-1 snapshot, keyed by sandbox
identifier alone, is also re-keyed by owning workspace. Either is validated
and saved as version 3 on open;
[`operations.md`](operations.md#manager-state-version-3) describes the
upgrade. A record whose key is not its own owner's workspace and sandbox is
refused. The
state file is created with owner-only permissions on Unix. The parent directory
is trusted deployment configuration and must be writable only by the Tahiti
service identity.

## One fenced manager

One manager owns the state, and two cases that could corrupt it are refused
instead ([ADR-062](adr/062-fenced-single-manager-state.md), #146):

- **A second manager.** `FileStateStore::open` holds an exclusive lock on a
  sibling `.lock` file for the store's lifetime. A second store on the same
  path fails with `StateHeld`. The lock ends with the process, even after a
  crash. It covers one host's local file system only.
- **A restored older snapshot.** `LeaseManager::open_anchored` checks the
  state against a rollback anchor kept outside the state's volume. The
  anchor records each commit's generation and the SHA-256 of the saved
  bytes, by compare-and-swap. Each commit saves the file, then moves the
  anchor, and only then takes effect. On open, a state older than the
  anchor, or a missing state when an anchor exists, fails with
  `StateRolledBack`. A state one unacknowledged write ahead of the anchor,
  as a crash leaves it, opens, and the anchor catches up.
- **A stale manager on another host.** A manager whose swap finds the
  anchor moved by another writer is fenced. It refuses every later
  operation, reads included, with `StateRolledBack`.

When the anchor is unavailable, every change is refused with
`persistence` and nothing in memory changes. A swap whose reply was lost is
settled by reading the anchor again before the next commit. In production
the anchor is `BlobStateAnchor`, one Azure blob. There is no standby
manager and no failover: R1 in [`release-blockers.md`](release-blockers.md).

## Idempotent acquisition

Sandbox acquisition accepts an explicit `Idempotency-Key` of 1–128 ASCII
letters, digits, dots, underscores, or hyphens. The durable key namespace is
the authenticated tenant and workspace; the recorded request remains bound to
the authenticated run. The fingerprint includes lease ID, complete validated
sandbox specification, and lease duration.

An exact replay returns the originally recorded lease, even if its lifecycle
subsequently becomes terminal. A resource conflict is also a durable terminal
outcome, so changing resource state does not change the response to a retry.
Reusing a retained key with a different request or run returns conflict. The
same key can be used independently by another tenant or workspace.

Records are retained for 24 hours from the first completed attempt. At the
retention boundary the key becomes a new request; normal lease-ID and active
sandbox conflict rules still apply. Every replay requires a currently valid
verified credential. A cached `AuthorizationContext` cannot replay a result at
or after its credential expiry.

## Reconciliation and external audit

The manager deterministically reconciles expired or released leases in record
key order: tenant, workspace, then sandbox identifier. It commits the attempt number before contacting the runtime,
so a manager restart resumes from durable progress. Cleanup is idempotent when
the resource is already absent and is limited to three attempts. Exhaustion,
driver failures, persistence failures, and audit-storage failures remain
visible as stable errors; they are never treated as successful cleanup.

Every attempt emits correlated lifecycle events containing sandbox, lease,
reason, outcome, attempt number, and timestamp. The append-only JSONL audit sink
flushes each event and uses owner-only permissions on Unix. Debug formatting
redacts event identifiers and audit paths.

Runtime cleanup uses a lease-bound `ReconcileTarget` and an observed immutable
resource UID. Drivers must revalidate tenant, workspace, run, sandbox, and lease
ownership immediately before deletion. A missing resource is success; altered
labels or a replaced UID fail closed without deleting anything.

Lifecycle tests use `FakeClock`; production callers use `SystemClock`. Reproduce
the focused positive and security-negative suite with:

```sh
cargo test -p tahiti-manager --all-targets
cargo test -p tahiti-azure --features testing --test blob_state_anchor
./tests/manager_state_contract.sh
```
