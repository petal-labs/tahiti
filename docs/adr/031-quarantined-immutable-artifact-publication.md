# ADR-031: Quarantined immutable artifact publication

## Status

Accepted.

## Context

Workspace output is guest-controlled and therefore hostile until it crosses a
trusted publication boundary. A path chosen by a caller can be replaced,
redirected through a symbolic link, or aliased to another file through a hard
link. Scanning a mutable source and publishing it later also creates a
time-of-check/time-of-use gap. Artifact identifiers and provenance must not
expose tenant identity, workspace identity, or source paths.

Publication retries must not create duplicate objects or permit an
idempotency key to name different content. Dependency failures must fail closed
without losing the quarantined evidence needed for a safe retry.

## Decision

Tahiti publishes one bounded regular file at a time through the trusted
`tahiti-artifacts` bridge. A request contains a validated relative source path,
the caller's expected `sha256:` digest, and a bounded idempotency key. The
tenant and workspace scope comes from authenticated control-plane state rather
than request input.

Source traversal starts from a pre-opened workspace directory. Every parent is
opened descriptor-relatively with no-follow semantics. The final entry must be
a regular file with exactly one link, and its device, inode, link count, and
size are checked around the bounded copy. Symbolic links, hard links, special
files, traversal components, oversized files, cancellation, and a checksum
mismatch are rejected. The required expected digest closes content-replacement
races that preserve inode and size.

The copied bytes enter a scoped quarantine under a deterministic identifier.
Quarantine entries are immutable: reusing the identifier with different bytes
is a conflict. The malware scanner receives that exact immutable entry, not the
mutable workspace path. A clean result records a validated scanner identity and
version. Malware and scanner failures publish nothing and leave the entry in
quarantine.

After a clean scan, Tahiti records an authorization audit event before the
artifact store is mutated. The store atomically creates both:

- an immutable object addressed by its `sha256:` digest; and
- a tenant/workspace-scoped idempotency receipt bound to the object and stable
  publication metadata.

The atomic store contract makes a dependency error retry-safe: a retry either
observes the original receipt or creates the object and receipt together. An
idempotency key cannot be rebound to different content or provenance. The
original publication timestamp is returned on retries.

Published provenance contains the artifact checksum and size, scanner and
policy versions, publication time, and one-way workspace and source bindings.
It never contains the raw workspace identity or source path. Consumers verify
the byte length and checksum against the receipt before use.

## Failure and audit semantics

Authorization is revalidated for every attempt. Cross-workspace access is
reported as not found. Invalid sources, checksum mismatches, malware,
quarantine conflicts, scanner failures, cancellation, expired identity, audit
failures, and store failures publish no new object. An unavailable audit sink
fails closed before publication.

Authorization and denial records contain only bounded decision data, hashed
scope and receipt identifiers, an optional checksum-addressed artifact ID, and
time. Errors and debug output are fixed and redacted; file bytes, paths, tenant
identifiers, workspace identifiers, and idempotency keys are excluded.

## Consequences

Published artifacts are immutable, content-addressed, independently
verifiable, and reproducible under concurrent retries. The quarantine boundary
prevents post-scan source replacement from changing published bytes. Production
quarantine, scanner, audit, and artifact-store implementations must preserve
the same immutability and atomicity contracts enforced by the in-memory test
implementations.

Directory trees, archives, browser downloads, retention policy, and quarantine
remediation workflows are out of scope for this decision.
