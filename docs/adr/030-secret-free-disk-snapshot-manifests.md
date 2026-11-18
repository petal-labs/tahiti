# ADR-030: Secret-free disk snapshot manifests

## Status

Accepted.

## Context

A durable workspace must survive compute eviction without restoring the runtime
state that previously had access to it. Process memory, browser profiles,
credentials, tokens, and authorization grants can all contain reusable secrets.
Serializing any of them would violate the resume-reauthorization boundary in
ADR-006 and could resurrect an expired grant.

A plain checksum inside a manifest detects accidental corruption but does not
detect an attacker who changes the manifest and recomputes that checksum.
Restore must also bind the disk to the authenticated workspace and current image
and policy rather than trusting values supplied by the manifest.

## Decision

Tahiti uses a disk-only snapshot mechanism. The snapshot manifest is bounded to
4,096 bytes, encoded as strict JSON, rejects unknown fields, and has schema
version `1`. It contains only:

- schema version and the fixed `disk` mechanism;
- immutable `sha256:` image digest;
- opaque workspace volume reference;
- bounded policy version;
- SHA-256 checksum of the durable disk contents;
- creation time;
- integrity-key version; and
- HMAC-SHA-256 integrity checksum.

The HMAC key is control-plane state supplied separately to the manifest manager.
Its bytes are never serialized, logged, returned, or placed on the workspace
volume. Version `0`, an all-zero key, mutable image tags, oversized values, and
malformed checksums are rejected. HMAC verification uses the library's
constant-time verifier.

The manifest schema has no fields for tokens, credentials, browser profiles,
process memory, run or lease identity, or authorization grants. Unknown fields,
including attempts to add those values, fail schema validation. VM memory
snapshots remain out of scope and require an exceptional security review.

## Snapshot and restore sequence

Creation requires fresh authenticated tenant/workspace identity and a healthy
clock, key-reference provider, backend, and external audit sink. The volume must
be detached so there is no live writer while its disk checksum is computed.
Tahiti verifies encrypted-volume ownership metadata before producing the signed
manifest.

Restore performs these checks before attaching compute:

1. Validate the bounded schema and supported version.
2. Verify the HMAC with the configured integrity-key version.
3. Derive the expected volume reference from authenticated tenant/workspace
   identity; a mismatch is reported as not found.
4. Require the manifest image digest and policy version to equal trusted current
   values supplied by orchestration.
5. Revalidate encrypted-volume ownership and compare the detached disk checksum.
6. Persist the authorization audit event and recheck cancellation.
7. Atomically recompare the expected disk checksum and attach the volume
   exclusively to the newly authorized compute identity.

The manifest never restores authorization. A fresh, unexpired workload
credential is required on every restore, and the existing volume backend still
enforces exclusive attachment.

## Failure and retry semantics

Malformed, unsupported, tampered, cross-workspace, stale-policy, stale-image,
and disk-checksum failures are terminal and attach nothing. Cancellation, audit,
clock, key-provider, and pre-attach backend failures are safe to retry. A backend
failure during the final attach has an uncertain outcome and is explicitly
unsafe to retry until reconciliation establishes attachment state. A live writer
produces a retry-safe conflict; callers must pause and detach it first.

Errors and debug output are fixed and redacted. Denials are written to the
external audit sink; an unavailable audit sink fails closed before attachment.

## Consequences

Disk contents can be reconstructed after compute loss while credentials and
runtime state cannot be resurrected. Integrity-key rotation is explicit in the
schema; a production deployment must retain the referenced key version for the
required restore window. Production backends must implement detached disk
checksum computation and checksum-guarded attachment without returning file
bytes.

This decision does not define provider-native copy/export lifecycle or artifact
publication. The current volume reference identifies the already durable,
encrypted disk; immutable artifact publishing is handled separately by TH-05.4.
