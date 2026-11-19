# ADR-039: Deterministic PetalFlow sandbox lifecycle nodes

- Status: Accepted
- Date: 2026-11-18

## Context

A PetalFlow graph run that uses a sandbox must claim it and must release it
on every way the run can end:
- completion;
- a node error or panic;
- cancellation;
- a worker crash.

ADR-002 keeps PetalFlow authoritative for runs, policy, and approvals, and
the security requirements forbid a model from creating or destroying
sandboxes, selecting a runtime, or changing policy. If acquiring a sandbox
were an agent tool, model output would control it. If release were only a
node at the end of the graph, every failed or cancelled run would leak a
claim.

Protocol 1.4 (ADR-009) had `createSandbox` but no release. PetalFlow has no
run finalizer: a node runs only if execution reaches it.

## Decision

### Protocol 1.5: `releaseSandbox`

- **Endpoint.** `POST /v1/sandboxes/{sandbox_id}/release`.
- **Keyed by acquisition.** It names the claim by the `Idempotency-Key` that
  acquired it, so callers need no lease ID and `createSandbox` is unchanged.
- **No body.** It returns the sandbox status.
- **Idempotent.** A claim that is already released, has expired, or never
  existed reports `stopped`. Releasing again is always safe, which is what
  retries and crash recovery need.
- **Both clients.** The Rust and Go clients (ADR-038) add it, with golden
  exchanges.

### Lifecycle nodes

The Go module `integrations/petalflow` (package `lifecycle`) provides two
PetalFlow node types:
- **`tahiti.sandbox.acquire`** claims the configured sandbox. Its config is
  closed: `sandbox_id`, `image`, and `scopes`.
- **`tahiti.sandbox.release`** releases a named acquire node's claim at a
  chosen point. Its config is `acquire`.

How the nodes keep model output out of the lifecycle:
- **Not agent tools.** `Register` adds both types as `control` nodes with
  `IsTool` false, so PetalFlow's Agent/Task validator rejects them as tools
  (AT-004).
- **Definition only.** The nodes read their request only from the graph
  definition, never from envelope variables, so upstream model output cannot
  change the sandbox, image, scopes, or claim key.
- **Closed config.** Any other config key fails hydration, including
  `runtime`, `policy`, `privileged`, `tenant_id`, and `idempotency_key`. The
  protocol has no runtime or policy field, so a graph cannot ask for either.
- **Release bound by the graph check.** A release node gets its sandbox from
  the acquire node's configuration. Before a run, the Guard checks that every
  release node names an acquire node in the same graph and binds it. An
  unbound release node refuses to run.

### Claim keys

`ClaimKey(run ID, acquire node ID, generation)` is `pf.` followed by the
SHA-256 of the three, in hex:
- it fits the protocol's key alphabet and length;
- a retried node within a worker generation names the same claim;
- each resume is a new generation with its own keys (ADR-041), because
  Tahiti replays a key's original lease even after it was released;
- create deduplicates on it, and release finds the claim by it;
- the server scopes keys by the authenticated tenant and workspace.

### The Guard

`Guard.Run` and `Guard.Resume` wrap PetalFlow's runtime:
1. **Fix the run ID.** If the caller gave none, the Guard chooses one before
   the run, so every claim key is known in advance.
2. **Check the graph.**
3. **Run it.**
4. **Release.** On every exit, it releases the claim of every acquire node in
   the graph:
   - this covers success, error, and cancellation, and a panic, which is
     re-raised after the release;
   - releasing claims the run never reached is harmless, because release is
     idempotent.

The release phase:
- **Survives cancellation.** It uses a context that the run's cancellation
  does not reach, bounded by `ReleaseTimeout` (30 seconds by default).
- **Retries transient failures.** It retries transport errors, timeouts, and
  5xx refusals, up to `ReleaseAttempts` (3 by default).
- **Reports what fails.** It joins any release failure to the run's error.

### Crash recovery

A worker that dies before the Guard returns leaves its claims live until
their server-side lease expires; the lease is the last line of defense.
ADR-041 supersedes this section's original design. The Guard records each
run's worker generations and claims in a `Binding`. `Guard.Resume` takes
the next generation by compare-and-swap, and releases the earlier
generations' claims before claiming again. `Guard.Sweep` releases the claims
of a run that will not continue, and supersedes any worker still running
it.

### Correlation

Each lifecycle event carries the PetalFlow run ID and node ID:
- `tahiti.sandbox.acquired`
- `tahiti.sandbox.acquire_failed`
- `tahiti.sandbox.released`
- `tahiti.sandbox.release_failed`

The nodes emit through the runtime's emitter, so their events pass through
PetalFlow's sanitizer, event bus, and handlers. The Guard's release events go
to the run's `EventHandler` with `source: guard`. The Guard also stamps
the run ID on any `tahiti.*` event emitted without one, such as the
`computer` tool's audit events (ADR-040), which run where the run ID is not
visible.

Events carry only the sandbox ID, its state, the worker generation, and, for
failures, the client's stable error kind (with the server's code, such as
`server:stale_lease`). They never carry error text, claim keys, or leases.

## Consequences

PetalFlow can use sandboxes without giving model output any control over
their lifecycle. A claim cannot outlive its run except across a worker crash,
which is bounded by the lease and closed by Resume or Sweep.

The Guard releases every acquire node's claim after every run, which costs
one release call per acquire node even when a release node already ran.

The integration module depends on PetalFlow v1.1.0 and takes the Tahiti Go
client from this repository through a `replace` directive. A separate
release of the client module is needed before code outside this repository
can import it without one.
