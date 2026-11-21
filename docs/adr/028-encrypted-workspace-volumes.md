# ADR-028: Encrypted workspace volume claims

- Status: Accepted
- Date: 2026-11-17
- Amended: 2026-11-21 (an Azure Disk CSI backend, ADR-056, issue #160)
- Amended: 2026-11-21 (the control plane's audited release, ADR-057, issue #169)

## Context

Workspace files must survive compute replacement without turning a run, user,
or guest-supplied identifier into storage authority. The guest is hostile and
may retain an old volume identifier, relabel a backend fixture, race retries,
or encounter an abandoned volume left by a partial provisioning operation.
Raw encryption keys and browser or credential state must never enter the
generic workspace volume.

ADR-003 makes tenant/workspace the persistent isolation scope. The project
architecture's ADR-006 direction separates the encrypted workspace disk from
the immutable image, browser profile, semantic memory, and workflow checkpoint.

## Decision

### Boundary and identity

- `tahiti-workspace` owns the workspace volume claim and attachment boundary.
- The authenticated tenant and workspace are the only source of ownership.
  Run identity is intentionally excluded so replacement compute and later runs
  can resume the same workspace after obtaining fresh authorization.
- A domain-separated SHA-256 binding deterministically selects one opaque
  volume ID per tenant/workspace. Callers may present a target returned by a
  prior claim, but cannot choose or alter the expected volume identity.
- Every claim and attach compares the backend record's volume ID, owner
  binding, encryption assertion, abandoned marker, and key reference with the
  current trusted values. Any mismatch is an integrity failure; it is never
  repaired or relabelled automatically.

### Encryption and key references

- A trusted `WorkspaceKeyProvider` maps tenant/workspace to a bounded opaque
  `keyref_...` identifier. The interface does not return raw key bytes.
- A production `WorkspaceVolumeBackend` must use provider-managed encryption at
  rest (for example, an encrypted CSI/storage class with an external KMS key)
  and persist the exact opaque reference in integrity-protected metadata.
- Tahiti never accepts a key reference from a guest request, logs it, serializes
  it into a guest-visible handle, or stores key material in workspace content.
- A key-manager outage fails closed before backend attach. Changing the key
  reference makes an existing volume ineligible to attach. Key rotation
  therefore requires a separately audited backend re-encryption operation that
  atomically updates the trusted mapping and record; silent reference changes
  are prohibited.
- Detach retains both data and key reference. Deletion and key destruction are
  intentionally outside this issue; abandoned volumes remain quarantined and
  cannot attach until an explicit recovery or deletion workflow is designed.

### Attachment, audit, and retry behavior

- Attach is exclusive to one bounded compute ID. Retrying the same attachment
  is idempotent; a second compute conflicts until the first detaches.
- Detach is idempotent for the matching compute and never deletes workspace
  data. Manager restart does not affect durable backend content.
- The external audit sink records the authenticated scope, opaque volume ID,
  compute ID, authorized operation, and trusted timestamp before each storage
  mutation. If audit is unavailable, no mutation is attempted. Audit events
  and debug/error surfaces contain neither file bytes nor key references.
- Cancellation is checked before audit and again before mutation. Identity,
  key, metadata inspection, and audit failures are retry-safe because no
  attach was attempted. A backend outage during attach is classified unsafe
  because the backend may have completed the side effect. Conflicts and
  integrity failures are never retried automatically.

### Backend contract and verification

`MemoryWorkspaceVolumeBackend` is a deterministic durable test backend, not a
production encryption implementation. It preserves payload across manager
restart and compute replacement so contract tests can verify lifecycle and
checksum behavior. Production adapters must supply encryption and durable
metadata guarantees behind the same fail-closed interface. ADR-056 adds
`AzureDiskVolumeBackend`, which keeps each volume as an Azure Disk CSI claim
encrypted through its key's Disk Encryption Set.

Tests prove:

- a prior checksum survives detach, manager restart, and replacement compute;
- claim, same-compute attach, and matching detach are idempotent;
- cross-workspace and overlapping-writer attaches are denied;
- abandoned, relabelled, key-mismatched, and unencrypted records expose no
  payload bytes;
- cancellation and key, backend, or audit uncertainty never attach; and
- identifiers, errors, debug output, and audit evidence are bounded and
  redacted.

## Consequences

The control-plane boundary can safely coordinate one encrypted persistent
volume per workspace without possessing encryption keys or exposing storage
metadata to a guest. A concrete provider adapter remains responsible for the
encrypted storage implementation and Kubernetes mount wiring; it cannot weaken
the ownership checks or accept guest-selected keys.
