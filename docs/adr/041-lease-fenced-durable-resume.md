# ADR-041: Lease-fenced durable resume

- Status: Accepted
- Date: 2026-11-18
- Amended: 2026-11-19 (public lease renewal, protocol 1.7, issue #142)
- Amended: 2026-11-19 (shared durable `BlobBindings`, ADR-048, issue #152)

## Context

A PetalFlow run checkpoints so that another worker can resume it after a
crash. The worker it replaces may not be dead: it can be partitioned, paused,
or slow, and wake up later. Resuming must therefore keep the workspace, give
the resumed worker the only right to act, and leave the old worker unable to
act at all. ADR-006 and ADR-029 require resume to reauthorize: checkpoint
state is not authorization.

Protocol 1.5 could not express this:
- **Identity alone.** Exec and file calls named only a sandbox. Tahiti
  authorized them by the workload's mutual-TLS identity, which two workers of
  one run share.
- **One claim key per run.** ADR-039's `ClaimKey(run, node)` was the same on
  every resume. The manager replays a key's original lease even after it was
  released or expired. A resumed worker would get either a lease that can no
  longer act, or the live lease of the worker it replaced.
- **No serialization.** PetalFlow's run store has no compare-and-swap, so two
  workers can resume one run at the same time. Its envelope is reachable by
  nodes and model output.

The manager already keeps one active lease per sandbox, never reuses a lease
ID, and checks a lease on every protected operation (ADR-029).

## Decision

### Protocol 1.6: the data plane names its lease

- `createSandbox` returns a `SandboxClaim`: the sandbox status, `lease_id`,
  and `expires_at_unix_ms`. A replay of the same `Idempotency-Key` returns
  the same lease.
- `execSandbox`, `readFile`, `listFiles`, `writeFile`, and `createDirectory`
  require a `Tahiti-Lease-Id` header.
- A lease that is released, expired, superseded, or another workload's is
  refused with 409 `stale_lease`, and nothing is done.
- `createSandbox` on a sandbox whose active lease belongs to another claim is
  refused with 409 `lease_conflict`. A sandbox has at most one writer.
- The lease travels in a header, not the body, because the guest channel
  embeds the public request models. The lease is host-side authorization and
  never reaches the guest.
- A 1.6 server refuses data-plane operations negotiated below 1.6. Both
  clients treat a data-plane answer negotiated below 1.6 as
  `incompatible_version`, because that server did not check the lease. A
  `createSandbox` answer without a lease, as a 1.5 server sends, is
  `malformed_response`, so an integration cannot obtain a lease from an old
  server.

### Protocol 1.7: public renewal

- `renewLease` (`POST /v1/leases/{lease_id}/renew`) extends the caller's
  active lease. Its body is `LeaseRenewRequest`: the version and the lease's
  `sandbox_id`, and nothing else.
- **The server sets the duration.** It extends the lease by its configured
  lease duration, measured from now, the same duration `createSandbox` uses.
  A client cannot ask for a longer lease, so a compromised worker cannot hold
  a sandbox longer than any other.
- A released, expired, superseded, or foreign lease is refused with 409
  `stale_lease`, and nothing changes. Renewal never revives an ended lease.
- `getLease` refuses the caller's own lease that is no longer active with 409
  `stale_lease`. An unknown lease and another workload's lease both fail
  with 403 `forbidden`, so the two look the same.
- **A renewed claim stays addressable.** Renewal moves the expiry recorded
  under the claim's `Idempotency-Key`, and keeps the key at least as long as
  the lease. A replay returns the renewed expiry, and `releaseSandbox` with
  that key still releases a lease that has outlived the key's usual
  retention.
- **The key decides a replay.** The server picks a fresh lease ID for every
  `createSandbox` call. A replay matches when its spec and duration match,
  whatever lease ID the server proposed, and returns the recorded lease.
- Both clients treat a renewal answer negotiated below 1.7 as
  `incompatible_version`.

### Worker generations and the run binding

The PetalFlow integration keeps a `Binding` per run in a `BindingStore`:
- `version`, the schema version, which is 1;
- `generation`, the worker generation allowed to act;
- `revision`, which increases on every update;
- one `ClaimRecord` per claim an acquire node made in a generation, with
  `wanted` (the run holds this sandbox at its checkpoint) and `released`
  (Tahiti confirmed the release).

`Swap` is compare-and-swap on the revision. `DecodeBinding` is strict:
- an unknown field or trailing data fails;
- another schema version fails with `ErrBindingVersion`, even if that version
  added fields;
- a claim from a later generation than the binding fails;
- an invalid sandbox ID fails;
- sizes are bounded.

The binding holds no lease and no credential. `MemoryBindings` is bounded
and stores encoded bindings. A deployment that resumes runs on other workers
uses `BlobBindings`, which keeps each binding in Azure Blob Storage and
swaps it by entity tag (ADR-048), or supplies another store with the same
compare-and-swap guarantee.

Claim keys include the generation:
`ClaimKey(run, node, generation)`. Retries within a generation reuse one
claim, and a resumed generation never reuses the lease of the generation it
replaced.

### The Guard

- **Run** creates the binding at generation 1. A run ID that already has a
  binding fails with `ErrBindingExists`; it must be resumed.
- **Resume** does these steps in order:
  1. **Advance.** It takes the next generation with one swap. If another
     resume won, it fails with `ErrResumeConflict` before any Tahiti call.
  2. **Reconcile.** It releases every claim of earlier generations that is
     not confirmed released. If any release fails, the resume stops before
     claiming. The records stay for the next attempt, which releases them.
  3. **Reclaim.** It claims again, under the new generation's keys, each
     sandbox the run still holds.
  4. **Run.** It resumes PetalFlow's run with the session in its context.
  5. **Release.** On every exit, it releases its own generation's claims.
- **Sweep** advances the generation, clears what the run holds, and releases
  every unreleased claim.
- **Acquire node.** It records its claim before making it, so a crash in
  between leaves a record that Resume and Sweep release. It refuses with
  `ErrSuperseded` when a later generation owns the run. Its lease goes into
  the run's session, never the envelope.
- **Completion and release.** A completed run, or a release node, clears
  `wanted`, so resuming a settled run claims nothing. A failed or paused run
  keeps it, so its resume claims the same sandboxes again.
- **Outside a Guard.** Lifecycle nodes fail with `ErrNoGuard`.
- **Checkpoint fencing.** `Run` and `Resume` hand PetalFlow a run store
  fenced to their generation. Before every `Create`, `Update`, `Cancel`, or
  pending-action completion, it checks the binding and refuses with
  `ErrSuperseded` once a later generation owns the run. Reads pass through.
  Without it, a worker that crashed, was superseded, and then woke up could
  write its stale checkpoint or failure over the resumed run's record. A
  settled run would then look resumable, and part of its graph could run
  again. The check and the write are two steps, because PetalFlow's store
  has no conditional write. A store with an update conditioned on the
  generation closes that window. The Phase 7 exit gate found this.

The `computer` tool takes its lease from the run with `lifecycle.LeaseFor`.
Without one it refuses with `lease_unavailable`, before policy and approval,
so no approval is spent. A stale lease surfaces as
`tahiti_error: server:stale_lease`.

### Why the workspace survives

A workspace belongs to the authenticated workspace identity and its volume
(ADR-028), not to a lease. A new lease on the same sandbox attaches the same
volume after the old compute is reaped (ADR-029), so files written before the
crash remain.

## Consequences

- **One writer.** A crash and resume never produce two writers. The old
  worker's lease is released before the new one is granted, the server keeps
  one active lease per sandbox, and every data-plane call names its lease.
- **The losing resume.** Of two concurrent resumes, the loser changes
  nothing.
- **Takeover.** A later resume supersedes an earlier one; the earlier one's
  calls fail as `stale_lease`.
- **After expiry.** A lease that expired after a worker crash cannot act,
  and resuming releases it harmlessly.
- **Fail closed.** A resume that cannot release an earlier claim does not
  proceed, so it can never hand out a second lease.
- **Settled stays settled.** A superseded worker cannot overwrite the
  resumed run's checkpoint, so a completed run cannot be resumed again.

What remains open:
- **Renewal in the Guard.** Protocol 1.7 makes renewal public, but the
  PetalFlow Guard does not yet renew its leases. A run that outlives its
  lease still fails with `stale_lease`.
- **No server.** No Tahiti HTTP server implements protocol 1.6 yet. The
  bridge is verified against fakes that enforce the published lease rules.
- **Durable store.** Closed by ADR-048: `BlobBindings` is shared by
  workers on any number of hosts.
