# ADR-012: Authenticated guest channel

- Status: Accepted
- Date: 2026-11-16

## Context

Phase 2 executes work inside a sandbox, so the manager needs a channel into
each guest. The guest is hostile and may hold guest root. A credential it
receives must reach no other sandbox, must not outlive the lease it was issued
for, and must not grant control-plane access. The manager must, in turn, prove
it is talking to the one guest that holds a specific tenant, workspace, run,
sandbox, and lease.

## Decision

- Use mutual TLS 1.3 with rustls and the ring provider, the TLS stack already
  in the dependency graph. TLS 1.2 and the aws-lc backend are not enabled.
- The manager holds an ephemeral, in-memory issuing authority
  (`GuestCredentialIssuer`). Its key is never serialized. The authority is
  name-constrained to `guest.tahiti.internal` and limited to 30 days. Dropping
  or restarting it invalidates every outstanding guest credential.
- A channel binding is the DNS name `g-<32 hex>.guest.tahiti.internal`. The hex
  is the first 128 bits of SHA-256 over a version tag plus the length-prefixed
  tenant, workspace, run, sandbox, and lease. It commits to every ownership
  field without revealing any of them to the guest or on the wire.
- Issuance requires a live verified authorization and an active, owner-bound
  lease (`LeaseManager::active_lease`). A stale, released, or foreign lease is
  `forbidden`.
- Each issuance creates two leaf certificates with the binding as their only
  SAN: a serverAuth certificate for the guest and a clientAuth certificate for
  the manager. Both expire at the earliest of the lease expiry, the
  authorization expiry, and 15 minutes.
- Rotation: after renewing a lease, the manager issues again and delivers the
  new bundle. The guest accepts a rotated bundle only for its existing binding.
  Earlier certificates stay valid only until their own expiry. There is no
  revocation list. The 15-minute ceiling is the bound on a leaked credential.
- The manager client revalidates the lease, the owner, the credential expiry,
  and the binding before dialing, then uses the binding as the TLS server name.
  The guest requires a client certificate chained to the authority with
  clientAuth usage, and checks that it is valid for its own binding. A guest's
  serverAuth certificate cannot authenticate as the manager.
- Wire format: one newline-terminated JSON request of at most 4,096 bytes per
  connection, using a closed schema, then one reply. Version 1 supports only
  `health`, and the reply contains no identifiers. Each connection has a
  5-second deadline and a guest serves at most 16 at once. Every failure closes
  the connection without a response or log. This internal single-operation
  surface is not the ADR-009 REST API. Streaming exec requires a later ADR.
- The guest bundle schema is closed and can represent only the guest's leaf
  certificate and key, the public authority certificate, the binding, and the
  expiry. Bundle files must be owner-only and at most 16 KiB.
- The `tahiti-guest` helper refuses to start as uid 0, with a mounted Kubernetes
  service-account token, or with any `TAHITI_*` or cloud credential or metadata
  environment variable.

## Consequences

Cross-sandbox, stale, mismatched-lease, foreign-authority, and unauthenticated
connections fail during the TLS handshake or the guest's binding check, before
any request is parsed. A compromised guest can only present its own short-lived
serverAuth identity.

ADR-058 delivers the bundle into the sandbox pod as a per-lease Secret mounted
read-only, and also accepts the kubelet's root-owned, group-readable file for
the helper's own group. The helper re-reads its bundle file every 30 seconds
to pick up rotations. Network-level blocking
of metadata endpoints is a separate egress-control deliverable. This channel
only guarantees that the helper itself holds and needs no such access.
