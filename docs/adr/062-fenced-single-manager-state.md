# ADR-062: A fenced single manager with a rollback anchor

- Status: Accepted
- Date: 2026-11-24

## Context

The lease manager keeps its state in one file, `FileStateStore`
(`manager-state.md`). It reads the file once at startup, keeps the state in
memory, and saves a full snapshot after every change. Release risk R1
(#146) named two gaps:

- **Two managers.** Nothing stopped a second process from opening the same
  file. Each would overwrite the other's snapshots. A release one manager
  recorded could be lost to the other's next save, so the released lease is
  live again. A sandbox one created could vanish from the state, so its pod
  runs with no lease, and a retry of its idempotency key creates a second
  one.
- **Rollback.** A restored older snapshot is a well-formed file, so it was
  accepted. Leases released after the snapshot are live again. Sandboxes,
  lease IDs, and idempotency keys used after it are forgotten.

The deployment already keeps to one replica: `Recreate`, on a local volume
pinned to one node. But the only recovery from losing that node is a
restore, which is the unsafe case.

We considered a leader-elected, fenced store in Azure Blob with a standby
manager. It would also survive losing the node. But it puts a 1 MiB blob
write and a lease renewal on every change, makes the service depend on
Azure Storage for every change, and needs leader election and takeover.

## Decision

Keep one manager, and make the two failure cases refuse instead of corrupt.

### An exclusive lock on the state

- `FileStateStore::open` takes an exclusive, non-blocking `flock` on a
  sibling `.lock` file and holds it while the store lives. It locks a
  sibling because every save renames a new file over the state.
- A second store on the same path fails with `StateHeld`, in the same
  process or another on the host. The kernel releases the lock when the
  process ends, so a crash never leaves the state locked.
- `flock` is reliable on local file systems, which is where the state
  lives. It protects nothing across hosts; the anchor does.

### A commit generation in the state

- State schema version 3 adds `generation`. Every commit saves a higher one.
- A version-2 file opens at generation 0 and is saved as version 3 before
  the manager serves, as the version-1 migration already was. An older
  manager then refuses the file, so a downgrade needs a reviewed migration
  (`operations.md`).

### A rollback anchor outside the state's volume

- `StateAnchor` is one small document, replaced only by compare-and-swap.
  It holds the last commit's generation and the SHA-256 of the exact bytes
  saved. In production it is `BlobStateAnchor`: one blob, written by entity
  tag as in ADR-048, in a container that a restore of the state's volume
  never touches.
- A commit saves the file first, then swaps the anchor from the previous
  commit's mark to the new one. Only then does the change take effect in
  memory, so callers see it only after both writes. If the anchor write
  fails, the change is refused and nothing in memory changes.
- On open (`LeaseManager::open_anchored`):
  - no state and no anchor is a new installation;
  - a state with no anchor is adopted: this is how the anchor is enabled;
  - an anchor with no state is refused (`StateRolledBack`): a lost file is
    the oldest rollback of all;
  - the anchored state opens;
  - a state with a higher generation also opens, and the anchor catches up.
    This is the one write a crash kept from the anchor. Nothing
    acknowledged it, and it is the newest state that exists;
  - anything else is refused (`StateRolledBack`).
- **Lost replies.** When a swap's outcome is unknown, the manager reads the
  anchor again before its next commit. If the anchor holds either the
  previous mark or the attempted one, the manager carries on from it; if it
  holds anything else, the manager is fenced.
- **Fencing.** If a swap finds the anchor moved by another writer, the
  manager is fenced. It is stale, and it refuses every later operation,
  reads included, until it is restarted. Restarting it runs the open check,
  which refuses its older state.
- An unreadable, unauthenticated, malformed, or oversized anchor fails
  closed. So does a missing container: only a missing blob reads as "no
  anchor".
- Production requires the anchor, as it requires workspace volumes. The
  service refuses to start without `state.anchor` when the runtime is the
  production profile.

## Consequences

- Two managers, or a restored older snapshot, can no longer re-grant a
  released lease or replay a consumed idempotency key
  (`crates/tahiti-manager/tests/state_fencing.rs`,
  `crates/tahiti-azure/tests/blob_state_anchor.rs`).
- Every change costs one small Azure Storage write, after the file's fsync.
  While Azure Storage is unavailable, every change is refused with
  `persistence`, and reads still answer.
- Only the state file as last committed opens. A backup taken before the
  last change is older than the anchor and is refused. After a refused
  start, an operator decides what is authoritative: they either recover the
  state file itself, or accept an older snapshot by deleting the anchor
  blob, a reviewed incident step (`recovery.md`). Accepting an older state
  brings back everything the rollback lost, so the runbook removes what
  the older state cannot know about first.
- There is still no failover. Losing the state's node stops the service
  until the node, or its volume, returns, or an older snapshot is accepted.
  That residual risk is R1, accepted at #57.
- Anyone who can write the anchor's container can disable rollback
  detection once, by deleting the blob. That container is a security
  boundary, like the approval and revocation stores' (ADR-048).
