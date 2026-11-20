# ADR-042: Cortex namespace authorization through a memory broker

- Status: Accepted
- Date: 2026-11-18
- Amended: 2026-11-20 (a production transport, and an expected version of 0 is refused, ADR-053, issue #157)

## Context

Cortex stores workflow memory for PetalFlow runs. It isolates data by a
`namespace` argument on every MCP tool call, but it authorizes nothing per
request. Any caller that reaches it can name any namespace. Its only
restriction, `cortex serve --namespace`, pins a whole process to one
namespace, so it cannot serve many workspaces safely.

A workload must therefore never reach Cortex directly or choose its
namespace. ADR-006 keeps Cortex outside the guest trust boundary, and the
security requirements bind host-side brokers to workload identity and a
current lease. ADR-024 already does this for connector actions.

## Decision

The `tahiti-memory` crate is a trusted memory broker. It is the only
component that reaches Cortex.

### Requests name no namespace

A `MemoryRequest` carries an opaque request ID, a lease and sandbox, and one
workflow context operation:
- `context_get`, a read;
- `context_list`, a read;
- `context_set`, a write.

Its wire form is closed and bounded:
- Unknown fields fail. A request cannot carry `namespace`, `tenant`,
  `workspace`, `run`, `run_id`, or a credential.
- A field that belongs to another operation fails rather than being ignored.
- Every limit is explicit:
  - keys up to 256 bytes, with no control characters;
  - values up to 64 KiB, and a null value fails;
  - cursors up to 512 bytes;
  - list pages of 1 to 100 keys;
  - TTLs of 1 second to 30 days;
  - the encoded request up to 68 KiB, checked before parsing.
- `scope` is required. `run` scopes context to the authenticated run, which
  the broker supplies; a request never names a run.

### Versioned namespace bindings

Operators configure a `NamespaceBindings` document:
`{"version": 1, "revision": n, "bindings": [...]}`. Each binding maps one
(tenant, workspace) to one namespace, with `read` or `read_write` access.

- **Default deny.** A workspace without a binding has no memory.
- **Lookup.** Bindings are keyed by tenant and workspace together, so a
  workspace of another tenant with the same name matches nothing.
- **Invalid documents fail to load:**
  - a workspace bound twice;
  - a namespace bound for two tenants;
  - more than 1,024 bindings;
  - revision 0.
- **Namespace syntax.** A namespace is lowercase segments separated by `/`,
  up to 128 bytes, with no empty, `.`, or `..` segment.
- **Strict decoding.** The version is probed first, so another schema
  version fails as a version even if its shape differs. Unknown fields,
  trailing data, and documents over 256 KiB fail.

Two workspaces of one tenant may share a namespace, for example with one
writer and one reader. That sharing is always explicit.

### Authorization order

`CortexNamespaceBroker::execute` takes the authenticated
`AuthorizationContext` and the request, then:

1. Reads trusted time from the lease manager, so identity and lease use one
   clock.
2. Requires the authenticated credential to be unexpired.
3. Requires the manager to confirm that the exact lease is live and owned by
   the caller's tenant, workspace, and run. This is the lease manager that
   Tahiti's other brokers share. A released, expired, superseded, or foreign
   lease is denied, and manager uncertainty fails closed.
4. Looks up the binding of the authenticated tenant and workspace. If there
   is none, the request is denied.
5. Refuses a write under a read-only binding.
6. Records the allow before acting. If the audit fails, Cortex is not
   called.
7. Checks cancellation. It then builds the Cortex call: the namespace comes
   from the binding and the run from the identity.

Every allow and every denial is audited before it takes effect.

### Cortex credentials stay in the broker

`CortexTransport` sends one MCP `tools/call` and returns the tool's
structured JSON.
- The implementation owns the Cortex endpoint and any service credential.
  No request, call, result, error, or audit record has a field for one.
- `CortexCall` is built only by the broker after authorization, and its
  `namespace` argument is the authorized one.
- Transport errors carry only a code, so no Cortex message, address, or
  credential can pass through them.

The broker checks each reply against the operation that asked for it:
- The reply must be at most 256 KiB and carry `schema_version` 1.
- It must echo the requested key, and versions must be non-negative.
- A write must advance the version.
- A listing must stay under its prefix and within its limit.
- A value reported for a key that does not exist is dropped.

Cortex adds fields without changing `schema_version`, so replies are not
closed. Results are rebuilt from the fields the broker knows, so an extra
field never reaches the workload. Results never name the namespace.

### Errors and audit are versioned

`MemoryError::envelope()` returns
`{"version": 1, "code", "message", "retry"}`.
- **Codes:**
  - `invalid_request`
  - `denied`
  - `audit_unavailable`
  - `configuration`
  - `cancelled`
  - `cortex_unavailable`
  - `cortex_rejected`
  - `version_conflict`
  - `outcome_unknown`
  - `response_rejected`
  - `internal`
- **Messages** are static.
- **Denials.** Every denial has the same envelope; only the audit records
  why: `expired_identity`, `inactive_lease`, `lease_unavailable`,
  `no_binding`, or `read_only`.
- **Audit records** carry:
  - `MEMORY_AUDIT_VERSION` 1;
  - the trusted subject;
  - the request ID;
  - the operation;
  - the revision of the mapping that decided;
  - for an allow, the namespace.

  They never hold a key, value, cursor, or credential.
- **Debug output** of every type is redacted.

### Retries, cancellation, concurrency

The broker never retries. Each error's retry safety says whether a retry is
safe:
- **Cancelled before dispatch:** safe, and Cortex is not called.
- **Cortex unreachable:** safe.
- **Rejected or a version conflict:** never.
- **Unknown outcome, or a reply rejected after dispatch:** unsafe for a
  write, which may have landed, and safe for a read.

Concurrent writers use `expected_version`, which Cortex checks, so exactly
one conditional writer wins and the others get `version_conflict`.

## Evidence

`crates/tahiti-memory/tests/namespace_broker.rs` runs against a fake Cortex
that isolates data by the namespace it is given, as Cortex does. It covers:
- an authorized run reading, writing, and listing only its namespace;
- **cross-namespace:** another workspace's namespace is a separate slot;
- **cross-tenant:** a foreign lease is refused, and a same-named workspace of
  another tenant gets nothing;
- **unbound and read-only bindings:** an unbound workspace is denied, and a
  read-only binding cannot write;
- **stale leases:** released and expired leases, and expired identity, are
  refused;
- **payload spoofing:** request fields naming a namespace, identity, run, or
  credential are refused;
- **mapping documents:** strict versioned and bounded decoding;
- **errors:** stable, redacted, versioned envelopes;
- **audit:** fail-closed;
- **credentials:** they stay in the broker, and extra reply fields are
  dropped;
- **replies:** malformed and mismatched ones are rejected;
- **retry classification:** cancellation and Cortex failures are classified;
- **concurrency:** concurrent conditional writes produce one winner.

Mutation testing broke each guarantee in turn; all 32 mutants fail the tests.

Reproduce with:

```sh
./tests/cortex_namespace_contract.sh
cargo test -p tahiti-memory --all-targets
```

## Amendment: an expected version of 0 is refused

A live run against Cortex (ADR-053) showed that Cortex treats an
`expected_version` of 0 or less as no condition at all. A conditional write
meant to create a key only if it is absent would silently overwrite it.
`MemoryOperation::context_set` therefore refuses an expected version of 0 as
`invalid_request`, and the in-memory fake follows Cortex's rule. Concurrent
writers still get exactly one winner when they condition on a version that
exists.

## Consequences

- **The boundary is the broker.** A workload reaches no namespace but the one
  bound to its authenticated workspace, whatever its payload says.
- **Deployment.** Cortex must be reachable only from the broker, for example
  with a network policy, because Cortex itself trusts every caller.
- **Transport.** This issue defined the transport boundary. ADR-053 adds
  `CortexSseTransport`, which holds the Cortex endpoint and credential.
- **Scope.** Only workflow context is brokered. Conversation, knowledge, and
  entity memory are follow-up work. Each new operation must be classified as
  a read or a write.
- **Static mapping.** Bindings are immutable once loaded. Changing them means
  loading a new document at a higher revision, and audit records name the
  revision that decided.
