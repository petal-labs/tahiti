# ADR-027: Broker revocation is fresh, durable, and fail closed

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-024 authorizes a broker action, ADR-025 resolves credentials inside trusted
execution, and ADR-026 consumes exact approval grants. Those decisions are
insufficient if a cached token or already-consumed approval can execute after a
connector or grant is revoked. Restart, dependency outages, cancellation, and
provider uncertainty must not silently restore access or cause automatic replay
of a privileged side effect.

The Phase 4 plan requires the next action after revocation to be denied, cached
or replayed authority to remain unusable, and broker dependencies to default
deny. The threat model also requires denial when policy, identity, credential,
or audit dependencies are uncertain.

## Decision

`RevocationRegistry` durably stores bounded sets of revoked connector names and
opaque approval grant IDs. `ApprovalLedger` requires a `RevocationChecker` and
checks fresh state before consuming a grant. The returned non-cloneable
`ApprovedBrokerAction` carries that same checker into `BrokerExecutor`, so an
executor cannot omit the revocation dependency.

The executor checks revocation twice: before resolving credential material and
again after token resolution immediately before connector dispatch. The second
check prevents a resolver cache or revocation concurrent with resolution from
restoring access. Revoked authority returns `Never` retry safety and does not
resolve another token or invoke the connector. A caller must obtain new,
non-revoked authority; the broker never retries automatically.

Each check reloads and validates the durable snapshot instead of trusting an
in-process cache. This makes a revocation committed by another registry or a
previous process visible to the next action. Connector and grant identifiers
are typed, canonical, and bounded. State is versioned, rejects unknown fields,
and is capped at 64 connectors, 1,024 grants, and 128 KiB.

### Persistence and audit ordering

`RevocationStateStore::compare_and_swap` conditionally replaces a complete
snapshot. The memory implementation compares and replaces under one mutex. A
database implementation must use parameterized statements in a transaction
with equivalent conditional-update semantics; this change adds no SQL.

Revocation is persisted before its external audit event. If that audit write
fails, the revocation remains burned and the caller receives an explicit safe
audit-unavailable error. Every clean or denied pre-dispatch revocation check is
also externally audited. Audit, clock, malformed-state, or store uncertainty
therefore returns no executable authority and never falls back to ambient,
guest, cached, or stale credentials. Events contain only the bounded connector
or opaque grant identifier, target kind, decision, and trusted timestamp;
debug and error surfaces are redacted.

### Retry and partial-failure contract

The broker exposes one shared `BrokerRetrySafety` vocabulary:

| Boundary outcome | Retry safety | Side-effect guarantee |
| --- | --- | --- |
| authorization clock/policy service or authorization audit unavailable | `Safe` | no approval or connector dispatch |
| approval/revocation store, clock, or audit unavailable | `Safe` | grant is not consumed, except a revocation already durably burned before its failed audit |
| OAuth/key-manager unavailable or refresh failed | `Safe` | connector was not called |
| connector unavailable before provider acceptance | `Safe` | connector contract says dispatch did not begin |
| revoked, malformed, denied, or provider-rejected authority | `Never` | retry requires new authority or changed input |
| connector cancellation, unknown outcome, invalid response, or projection failure after dispatch | `Unsafe` | provider side effect may have occurred |

Cancellation before dispatch remains `Safe`. No error path automatically
retries. Once dispatch begins, revocation cannot roll back a provider side
effect; it prevents the next action while the existing result retains ADR-025's
honest partial-failure classification.

## Evidence

`crates/tahiti-broker/tests/revocation.rs` covers:

- connector revocation denying the next action without token resolution;
- durable revocation after registry restart;
- grant revocation denying repeated consumption attempts;
- revocation during token resolution rejecting the returned cached token;
- store outage leaving the grant unconsumed and explicitly safe to retry;
- executor dependency outage before credential or connector access;
- failed revocation audit preserving the durable revocation;
- clean-check audit outage failing closed before token resolution; and
- strict input bounds and redacted observable surfaces.

Existing authorization and OAuth tests cover policy/identity clock, key-manager,
connector, cancellation, and partial-failure classifications. Reproduce with:

```sh
cargo test -p tahiti-broker --all-targets --all-features
```

## Consequences

Every approved dispatch now requires reachable durable revocation state and
external audit twice, increasing trusted-path latency. That cost buys a fresh
decision after potentially cached token resolution and removes optional
revocation wiring. Concrete stores must provide strongly consistent
conditional replacement; eventual-consistency stores are unsuitable.

Revocation is monotonic in this capability. Restoring a connector or reusing a
grant requires separately reviewed new authority rather than deleting history.
