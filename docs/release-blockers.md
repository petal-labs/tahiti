# Release blockers

This register lists every known gap between the current repository and a 1.0
release. The Phase 8 gate (#57) cannot pass while a `B` blocker is open,
unless it has explicit, owned acceptance. Each `R` residual risk needs the
same explicit acceptance, with an owner, at that gate.

Every entry has a tracking issue. A new finding adds a row and an issue in
the same change.

## Open blockers

| ID | Blocker | Impact | Tracking | Owner | Status |
| --- | --- | --- | --- | --- | --- |
| R1 | Single manager, no failover | Lease state has one manager and no standby. Losing the state's node stops the service until the node returns, or until an operator accepts an older snapshot (`recovery.md`). A second manager and a restored older snapshot are refused (ADR-062). | [#146](https://github.com/petal-labs/tahiti/issues/146) | Project maintainer | Accepted by the maintainer for a later phase (2026-12-07) |
| R2 | Deleted browser profiles are not crypto-shredded on their own | Every profile shares one store volume, so the blocks a deleted profile freed stay protected by the store volume's key, not the profile's, until that volume is destroyed. Only a holder of that volume and its key could read them; no tenant, guest, or API caller can (ADR-032, `recovery.md`). | [#195](https://github.com/petal-labs/tahiti/issues/195) | Project maintainer | Accepted by the maintainer for #57 (2026-12-07) |

## Closed for Phase 8

These items closed with published evidence:

- Atomic write follow-ups (B6): [#77](https://github.com/petal-labs/tahiti/issues/77).
  On Linux a write streams into an anonymous file, so a helper killed
  mid-write leaves nothing in the workspace. A failure after the content may
  have become visible is `unconfirmed` (protocol 1.8). Every write and
  directory creation is audited before effect, with a keyed path reference
  instead of the path (ADR-016 amendment, ADR-043). The Phase 2 exit gate
  runs each test by name.
- Browser profile volume on Kata (B7): [#108](https://github.com/petal-labs/tahiti/issues/108).
  The encrypted per-workspace profile volume and a tmpfs profile were
  measured on Kata on the production storage class
  (`runtime/evidence/azure-2026-11-25-profile-storage.json`).

- Supply-chain admission: #51.
- Kata production profile: #52.
- Cross-tenant red team: #53.
- Failure and disaster recovery: #54.
- Capacity and performance: #55.
- The control-plane service (B1): #142. The `tahiti` service serves protocol
  1.7 on a cluster built from `install.md`, and both clients pass against it
  (`runtime/evidence/azure-2026-11-20-control-plane-service.json`).
- Production adapters (B2): #143. Every boundary trait has a production
  adapter with live evidence and a recorded outage scenario (ADR-048 to
  ADR-056), and each sandbox mounts its workspace's encrypted, persistent
  volume, proven on AKS with Kata across compute replacement (ADR-057,
  `runtime/evidence/azure-2026-11-21-workspace-mounts.json`). Its defense in
  depth, admission of only the service's own Sandboxes, checksum Jobs, and
  network policies with baseline Pod Security on the namespace, is ADR-060
  ([#174](https://github.com/petal-labs/tahiti/issues/174)), proven on AKS
  (`runtime/evidence/azure-2026-11-23-sandbox-admission.json`).
- The guest helper in Kata, B3's first part: #79. Each leased sandbox runs
  the helper from a per-lease bundle (ADR-058), and on AKS with Kata it passed
  exec, cancellation, file, path-escape, credential, ingress, and bundle
  rotation checks, with every in-guest egress attempt denied
  (`runtime/evidence/azure-2026-11-22-guest-conformance.json`).
- Guest egress in Kata, B3's second part: [#177](https://github.com/petal-labs/tahiti/issues/177).
  The service runs the egress proxy, and a sandbox that asks for egress, of
  an identity with rules, reaches those destinations through the guest's
  forwarder (ADR-059). On AKS with Kata, curl reached the one allowed
  destination under the lease's interception authority, also after
  renewal; a denied destination, direct connections, the proxy without the
  guest's identity, an identity without rules, and the lease's identity
  replayed after release were each refused, and a sandbox without egress
  still reached nothing (`runtime/evidence/azure-2026-11-23-guest-egress.json`).
- Release artifacts (B4): [#144](https://github.com/petal-labs/tahiti/issues/144).
  The service and guest images are built reproducibly and published with
  signed provenance, SBOM, and scan attestations, which admission accepts
  through the production OCI source under the release trust policy. The Go
  client is the tag `protocol/go/v1.7.0`, importable with no `replace`
  (ADR-061, `runtime/evidence/azure-2026-11-23-first-release.json`).
- Operator commands, B5's first part: [#145](https://github.com/petal-labs/tahiti/issues/145).
  Operators are principals of their own, bound to the tenants they manage,
  and every command is audited before it acts (ADR-047). A sandbox whose
  cleanup exhausted its retries is cleared with
  `POST /v1/operator/sandboxes/clear-exhausted`, which deletes a running
  resource only by its confirmed UID and refuses anything still live
  (`recovery.md`).
- Workspace volume lifecycle, B5's second part: [#189](https://github.com/petal-labs/tahiti/issues/189).
  An operator retires a detached volume, which then never mounts, and can
  recover it while its disk and key are intact. Destruction deletes the
  volume's key with the operator's own credentials; the service confirms
  it only when Key Vault reports the key purged, and still never deletes a
  claim, disk, or key (ADR-056, `recovery.md`).
- Browser profile deletion, B5's last part: [#190](https://github.com/petal-labs/tahiti/issues/190).
  An operator deletes a profile no browser session holds, bound to its
  profile ID, and it never launches again under its key. The operator
  destroys the key, and the service confirms it only when Key Vault reports
  it purged (ADR-032, ADR-047, `recovery.md`). The store volume's key still
  protects the freed blocks until per-profile volumes land (#195).
- Fenced single-manager state, R1's corruption cases: [#146](https://github.com/petal-labs/tahiti/issues/146).
  An exclusive lock keeps a second manager off the state file, and a
  rollback anchor in Azure Storage, moved by compare-and-swap on every
  commit, refuses a restored older snapshot and fences a stale manager on
  another host. Neither can re-grant a released lease or replay a consumed
  idempotency key (ADR-062). What remains of R1 is the lack of failover.
- Sandbox IDs scoped to the owning workspace (B8): [#150](https://github.com/petal-labs/tahiti/issues/150).
  The manager keys each sandbox by owning tenant, workspace, and ID, so a
  claim never reveals or is blocked by another tenant's sandbox. State
  version 2 migrates version-1 files on start (`operations.md`). The
  `RT-LEASE-002` red-team probe proves the answer is the same for an ID
  another tenant holds as for one nobody holds.

The release documentation and fresh-cluster validation (#56) close with this
register.
