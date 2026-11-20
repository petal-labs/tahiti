# ADR-026: Approval grants bind exact broker actions

- Status: Accepted
- Date: 2026-11-17
- Amended: 2026-11-20 (the connector receives the approved input, ADR-052, issue #156)

## Context

ADR-024 authorizes an exact broker scope and ADR-025 keeps OAuth credentials
inside trusted execution. An interactive approval must not become authority for
a different argument, request body, destination, identity, lease, or later
replay. Concurrent consumers must also be unable to spend the same use twice.

The approval boundary handles potentially sensitive arguments and bodies, and
storage or audit uncertainty must never produce executable authority.

## Decision

`tahiti-broker` issues an opaque `ApprovalGrant` for one complete trusted
`AuthorizedBrokerAction` and one `ApprovalInput` digest. The stored binding
contains tenant, workspace, run, lease, sandbox, credential reference,
connector, action, resource, canonical destination, input digest, expiration,
allowed uses, and remaining uses. A grant cannot outlive its authorized lease.
Identifiers, counts, state, arguments, and bodies have explicit bounds.

Grant consumption accepts the authorized action by value. It checks trusted
time and every binding field, persists the decremented use count atomically,
records an external audit event, and only then returns a non-cloneable
`ApprovedBrokerAction`. `BrokerExecutor::execute` consumes that wrapper by
value, so raw authorization cannot reach the connector and one wrapper cannot
dispatch twice.

### Canonical input digest

Argument names are validated lowercase ASCII identifiers and are sorted by
raw UTF-8 bytes in a `BTreeMap`; duplicate names are rejected. Values are
validated but otherwise preserved exactly. The body is hashed as exact bytes,
without JSON, Unicode, whitespace, or newline rewriting.

The SHA-256 preimage is the following unambiguous, versioned byte frame:

1. ASCII domain `tahiti-approval-input-v1` followed by a zero byte;
2. argument count as unsigned 32-bit big-endian;
3. for each sorted argument, name length and name bytes, then value length and
   value bytes, with each length unsigned 32-bit big-endian; and
4. body length as unsigned 64-bit big-endian, followed by exact body bytes.

Only the lowercase hexadecimal digest is retained. Temporary normalized value
copies are zeroized on drop. Arguments and bodies are never stored in grant
state or audit events.

### Persistence, audit, and failures

`ApprovalStateStore::compare_and_swap` is an atomic complete-snapshot contract.
The memory implementation compares and replaces the snapshot under one mutex.
A database implementation must use a parameterized transaction with equivalent
conditional-update semantics; this change adds no SQL. A ledger reloads and
revalidates state after a lost race, so concurrent double-use across threads or
separate ledger instances yields exactly one winner.

Malformed, unknown-version, duplicate, oversized, non-canonical, or unavailable
state fails closed. A save failure leaves the in-memory use unchanged and
returns no executable wrapper. If the consumed audit write fails after durable
persistence, the use remains burned and no wrapper is returned. This ordering
prefers denial over an unaudited side effect. Denials are themselves externally
audited with an opaque grant ID, trusted subject, trusted time, and stable reason;
errors and debug output do not reveal resources, arguments, bodies, or provider
details.

The executor performs no automatic retry. Pre-dispatch cancellation consumes
the single wrapper but causes no connector call. Callers must obtain a new
authorization and approval for any retry. Once dispatch begins, ADR-025's
explicit safe, never, and unsafe outcome classifications continue to apply.

## Evidence

`crates/tahiti-broker/tests/approval_grants.rs` covers:

- successful exact binding, consumption, dispatch, and external audit;
- deterministic argument ordering and exact body hashing;
- changed arguments, changed body, and alternate destination denial;
- expiry, replay after restart, and same-ledger and cross-ledger concurrent
  double-use denial;
- fail-closed persistence and audit uncertainty, including durable use burn;
- lease-bound expiry, typed bounds, malformed input, and redacted surfaces.

Existing OAuth execution tests now create and consume an approval before every
dispatch. Reproduce with:

```sh
cargo test -p tahiti-broker --all-targets --all-features
```

## Amendment: the approved input reaches the connector

The approval first bound the input only as a digest, so no connector could
act on it. `ApprovalInput` now also keeps the normalized arguments and
body, in zeroizing memory. `consume` attaches the input it verified to the
`ApprovedBrokerAction`, and `ConnectorInvocation` exposes exactly that
input. What executes is what the approver saw, byte for byte.

## Consequences

Every privileged connector dispatch requires exact authorization, consumed
approval, and the fresh revocation checks defined by ADR-027. Changing any
bound field requires a new grant. Durable state implementations must provide
atomic replacement or an equivalent transactional conditional decrement;
eventual-consistency stores are not suitable for grant consumption.
