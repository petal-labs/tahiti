# ADR-047: Control-plane service

- Status: Accepted
- Date: 2026-11-19
- Amended: 2026-11-21 (workspace volumes and their RBAC, ADR-057, issue #169)
- Amended: 2026-11-24 (operator identities and the exhausted-cleanup command,
  issue #145)
- Amended: 2026-11-24 (workspace volume retirement, recovery, and verified
  destruction, issue #189)

## Context

Every control-plane component was a library: the lease manager, the
Kubernetes driver, the guest credential issuer, and the guest channel. No
binary served sandbox protocol 1.7, so the clients were verified only
against fakes (release blocker B1, issue #142). A service that wires those
components together decides several things the libraries leave open: how a
connection becomes an authorization, which configuration it trusts, what it
audits, how the data plane reaches a guest, and when it reconciles.

## Decision

### One binary, one closed configuration

- `tahiti --config <path>` is the service. Its configuration is one closed
  JSON document of at most 4 MiB (`ServiceConfig`).
- Every security setting is required and has no default:
  - the TLS chain, key, and client CA;
  - the identity bindings;
  - the lease duration;
  - the reconcile interval;
  - the state file;
  - four audit files;
  - the sandbox namespace.
- An unknown field, a relative or traversing path, two streams sharing one
  file, or an out-of-bounds value refuses the document.
- There is no runtime field. The service always uses the driver's
  production Kata profile, and no configuration can select gVisor.

### Identity is the client certificate

- The listener speaks only TLS 1.3, and requires a client certificate
  issued under the configured client CA.
- The principal is the leaf certificate's only URI SAN, which must be a
  SPIFFE ID. A certificate with no URI, two URIs, or another scheme is
  `invalid_identity`.
- A trusted binding maps the principal to its tenant, workspace, and run
  (ADR-003). The certificate's `notAfter` is the credential expiry the
  lease manager checks. An unbound principal is `invalid_identity`.
- Headers never carry identity. A request with `Authorization`, `Cookie`,
  `Forwarded`, a forwarded client certificate, or a header naming a tenant,
  workspace, run, principal, identity, subject, or SPIFFE ID is refused
  with 400 `untrusted_identity`, even when it matches.

### Fixed checks and redacted refusals

- Checks run in a fixed order, and each refuses before anything later runs:
  1. identity headers;
  2. the route;
  3. the negotiated version;
  4. the certificate identity;
  5. the closed request schema;
  6. the operation.
- Every refusal is the protocol's error envelope, with one status, code,
  and fixed message per kind. Nothing from the request, the identity, or
  the cause reaches the caller.
- A foreign lease is `stale_lease` on renewal and the data plane, and
  `forbidden` on `getLease`. In both cases it looks the same as an unknown
  lease.
- Bodies are bounded before they are read: 64 KiB for JSON, and 16 MiB for
  a file write. Each connection carries one request, with a 10-second
  handshake, a 10-second header, and a 120-second request deadline. The
  service serves at most 256 connections at once.

### Audit before effect

- Every authenticated request records one control audit event before it has
  any effect: the operation, tenant, workspace, run, and the sandbox and
  lease it names. It records no path, argv, content, or credential.
- If the event cannot be recorded, the request is refused with `internal`
  and nothing happens. Lifecycle, exec, and runtime decisions keep their own
  append-only streams (ADR-005, ADR-013, ADR-046).

### Lease IDs and creation

- The service chooses each lease ID: `lease_` and 128 random bits. The
  Idempotency-Key decides a replay (ADR-041).
- A claim is created once. A replay of a pending claim asks the driver
  again, which is idempotent, so a claim becomes ready on replay. A replay
  of an ended claim reports `stopped` and creates nothing.
- A runtime failure marks the sandbox `failed`, and the caller gets
  `internal`. A failed sandbox never becomes ready.

### The data plane reaches only a delivered guest

- Before a sandbox is created, the service issues a lease-bound guest
  bundle (ADR-012) and hands it to the runtime's `GuestDelivery`. Once the
  sandbox is ready, the runtime reports the guest helper's address. Exec and
  file operations use only that address, over the guest channel's mutual
  TLS.
- Renewal delivers fresh credentials. This also restores the credentials
  after a restart, because the guest authority lives only in memory.
- On Kubernetes, the driver is the `GuestDelivery`: each lease's bundle is
  one Secret its sandbox mounts, and its guest is reached at the pod address
  (ADR-058).
- Exec is unary (ADR-009): the service accepts the command, runs it in the
  background, and keeps no output. A running command stops when its lease
  ends or the service shuts down. At most 64 run at once, and a further exec
  is refused rather than queued.

### Continuous reconciliation

- Every `reconcile.interval_ms`, one pass marks expired leases, then reaps up
  to 32 ended sandboxes. Each is UID-bound and audited before deletion
  (ADR-046).
- A failed pass stops and is retried at the next tick. Its RTO terms are in
  `docs/recovery.md`.

### Operator commands

- An operator is its own principal, bound in an optional `operators`
  section to the tenants it manages. Its certificate is verified under the
  same client CA. No principal is both a workload and an operator, so
  neither can act as the other.
- Operator routes live under `/v1/operator/`. They run the same fixed
  checks, but authorize against the operator bindings: a workload or
  unbound principal is `forbidden` there, and an operator is
  `invalid_identity` on every workload route.
- A command names its resource in full. It is refused with `forbidden`
  for a tenant the operator does not manage, before any audit or effect.
  Otherwise it records an operator audit event, in its own stream, naming
  the operator and the resource, before it acts. If that event cannot be
  recorded, it is refused with `internal` and nothing happens.
- The first command is `POST /v1/operator/sandboxes/clear-exhausted`
  (#145). It finishes the cleanup of one sandbox whose retries are
  exhausted, by tenant, workspace, sandbox, and lease. A resource that still
  runs is deleted only by the UID the operator confirmed in the cluster.
  It takes the reconciler's own guard, so it never runs alongside a pass,
  and it ends the way a reap does. Each outcome is in the lifecycle audit,
  with reason `operator_requested`.
- It is idempotent: a lease with no record awaiting cleanup, because it was
  cleared or never existed there, is `already_clear` and changes nothing.
  A live lease, or a cleanup with retries left, is `lease_conflict`, and so
  is a running resource without its confirmed UID. Neither changes anything.
- The volume commands (#189) are `POST /v1/operator/volumes/retire`,
  `.../recover`, and `.../confirm-destroyed`, each naming a tenant,
  workspace, and the claim's resource UID (ADR-056). Retire quarantines a
  detached volume and names its key. Recover returns it while disk and key
  are intact. Confirm reports the key `present`, `soft_deleted`, or
  `purged`. A UID mismatch, an attached volume, a volume that is not
  retired, one that cannot be recovered, and an unverified record are each
  `lease_conflict`. A service without workspace volumes refuses them.
- The browser profile commands (#190) are
  `POST /v1/operator/browser-profiles/delete` and `.../confirm-destroyed`,
  each naming a tenant, workspace, and the profile's ID, which must be the
  one derived from them (ADR-032). Delete removes a profile no browser
  session holds, in this process or any other on the store's root, and
  closes it to its key; it names the key to destroy and whether it is
  exclusive. Confirm reports that key `present`, `soft_deleted`, or
  `purged`. Another workspace's ID, a held profile, and a profile not yet
  deleted are each `lease_conflict`. An uncertain key binding, store, or
  key manager is `internal`. A service without a browser profile store
  refuses them.

### Fail-closed startup

- Before it listens, the service proves these, in order:
  1. the TLS material;
  2. the identity policy;
  3. that every audit file, the operator stream included, opens for
     owner-only appending;
  4. the driver's preflight: the `kata-qemu` `RuntimeClass` is backed by its
     handler, and the namespace's isolation policy denies all traffic, with
     the runtime decision audited;
  5. the lease state.
- Any failure exits with a fixed message, and nothing is served.

## Consequences

- The Rust client now passes its operations against the real service, over
  real mutual TLS. Unauthenticated, cross-tenant, stale-lease, malformed,
  and dependency-failure cases are tested against it.
- Lease state is still owned by one process (R1, #146). Since ADR-062 a
  second manager is refused rather than accepting leases of its own, and a
  restored older snapshot is refused, but there is no failover.
- On Kubernetes, the data plane reaches each sandbox's guest helper
  (ADR-058). Its live conformance in Kata is #79.
- The service runs the egress proxy and registers each lease's grant with
  it (ADR-059), proven live in Kata in #177.
- The deployment is one `Recreate` replica on a system node under the
  restricted Pod Security Standard. Its account may only create, read, and
  delete Sandboxes, read or create the isolation policy, and read the
  `kata-qemu` RuntimeClass. `verify-default-install.sh` proves that by
  impersonation. A cluster built from `install.md` passed this, and both
  clients passed every operation against it
  (`runtime/evidence/azure-2026-11-20-control-plane-service.json`).
