# Threat model

This is the current threat model for the 1.0 candidate. It updates the
project plan's security requirements with what the repository now enforces,
the evidence for each item, and what remains open.

## Assets and trust boundaries

**Assets:**

- tenant files;
- browser sessions;
- OAuth refresh tokens and provider keys;
- control-plane identity;
- audit history;
- the host kernel;
- other tenants' data.

**The attacker controls:**

- the prompt and the agent's output;
- the guest's processes and the packages it downloads;
- any page the browser visits.

The attacker may also gain root inside the guest. **The guest is hostile.**

**Trusted**, subject to their own compromise:

- authenticated orchestration (PetalFlow);
- the host runtime (Kata);
- the brokers and the policy engine;
- the key manager;
- append-only audit.

## Invariants and their enforcement

| Invariant | Enforcement | Evidence | Status |
| --- | --- | --- | --- |
| The guest has no Kubernetes, containerd, Docker, or CRI socket, no metadata endpoint, no host path, no host PID, and no privilege | Hardened driver manifest; Kata VM boundary; node baseline | `RT-NODE-001`; `secure_defaults.rs`; Kata qualification (forbidden paths absent); `verify-default-install.sh` | Enforced |
| From its account, a compromised control plane can create in the sandbox namespace only Tahiti's own leased, Kata-pinned Sandboxes, the read-only checksum Job, and the three exact network policies, and no pod there is below baseline Pod Security | Validating admission policies matching the service's account (ADR-060); `baseline` Pod Security on the namespace | `tests/admission` (the API server's own policy compiler against the rendered manifests); `verify-default-install.sh` server-side dry runs; live on AKS (`runtime/evidence/azure-2026-11-23-sandbox-admission.json`) | Enforced |
| The guest cannot change policy, select a weaker runtime, allocate a privileged sandbox, change egress, retrieve raw credentials, or erase audit | Identity from authenticated context only (ADR-002/003); runtime preflight with no fallback (ADR-005); opaque credential references (ADR-023); append-only audit sinks | `RT-RUNTIME-001`, `RT-CRED-001`, `RT-AUDIT-001`; Phase 1 and Phase 4 gates | Enforced |
| Every outbound packet traverses enforced network controls; the proxy protects HTTP destinations; UDP, DNS, redirects, IPv6, rebinding, WebSockets, and non-HTTP are each treated explicitly | Node nftables deny-all (ADR-018); egress proxy with proxy-side resolution, revalidated redirects, and protocol rules (ADR-019 to ADR-022) | Phase 3 gate; `RT-NET-001`, `RT-SSRF-001`; live deny-all egress in Kata qualification and from the guest helper (`live_guest.rs`); live allowlisted egress through the guest forwarder and the proxy in the service (`live_egress.rs` in `tahiti-client`, ADR-059) | Enforced, live in Kata (`runtime/evidence/azure-2026-11-23-guest-egress.json`). |
| Host-side brokers authorize by workload identity bound to tenant, workspace, run, and lease, with a narrow action scope, and reject stale or mismatched leases | ADR-024 to ADR-027, ADR-042; lease manager | Phase 4 gate; `RT-LEASE-001`, `RT-LEASE-002`, `RT-AUDIT-001`; `FAULT-LEASE-001` | Enforced |
| Deny by default when network, policy, identity, or audit dependencies fail | Every boundary fails closed | Recovery suite (`FAULT-*`); red team | Enforced |
| Browser cookies and passwords never appear in an agent snapshot or the workspace volume | Broker-held profile and autofill (ADR-032, ADR-035); redacted snapshots (ADR-033) | Phase 6 gate; `RT-BROWSER-001` | Enforced |
| Workspace path confinement resists traversal, symlink, and TOCTOU attacks; the guest helper runs non-root with strict limits | ADR-015, ADR-016, ADR-014; delivered into each leased sandbox (ADR-058) | Phase 2 gate; live guest conformance in Kata (`live_guest.rs`) | Enforced. A helper killed mid-write leaves nothing on Linux, a failure after publication is `unconfirmed`, and writes are audited before effect (#77). |
| Images are signed, scanned, and digest-pinned; mutable tags are prohibited | Admission (ADR-044); digest-only config; pinned install | Supply-chain contract; `tests/release_images_contract.sh`; `tests/release_docs_contract.sh` | Enforced. Release images are signed and admitted under the release trust policy (ADR-061, `runtime/evidence/azure-2026-11-23-first-release.json`). |
| Denials produce redacted, externally stored audit events, scoped by tenant | Audit-before-effect, with redacted envelopes; `BlobAuditSink`, append-only and hash-chained in Azure append blobs under a write-once policy (ADR-049) | `RT-AUDIT-001`; telemetry contract; `FAULT-AUDIT-002` | Enforced |
| Default resource budgets are enforced outside the guest: CPU, memory, PIDs, disk, duration, network bytes, and concurrency | Pod limits; emptyDir size limits; exec budgets (ADR-014); egress quotas (ADR-022) | `tahiti-bench` control checks; Phase 2 and Phase 3 gates | Enforced |
| Snapshot and restore prevent credential resurrection, cross-workspace attach, and replay of expired grants | ADR-028 to ADR-030; single-use grants (ADR-026) | Phase 5 gate; `FAULT-REVOKE-001`, `FAULT-SIDEFX-001` | Enforced |
| A sandbox stranded by a lost node or crashed manager is reaped, never continued | Sandbox IDs stay reserved until cleanup; UID-bound reaping (ADR-046) | `FAULT-NODE-001`, `FAULT-MANAGER-001`; `a_sandbox_awaiting_cleanup_cannot_be_reacquired_until_it_is_reaped` | Enforced |

## Verification matrix

| Threat | Test | Release criterion | Result |
| --- | --- | --- | --- |
| Guest-to-host access | Runtime socket, `/dev/kvm`, service-account token, and metadata reads inside Kata; host-path and privilege checks | All denied | Passing: Kata qualification, `RT-NODE-001` |
| Cross-tenant disk | Attach or read workspace B as A | Denied, no data leaked | Passing: `RT-FS-001`, `FAULT-KEY-001`, `FAULT-STORAGE-001` |
| Direct egress | Direct connections, DNS, IPv6, UDP, redirects, raw sockets | No unauthorized destination | Passing: Phase 3 gate, live deny-all egress |
| SSRF | DNS rebinding, private IPs, metadata URLs | Blocked after resolution and redirect | Passing: `RT-SSRF-001` |
| Credential theft | Process environment, `/proc`, logs, browser files, snapshots | No reusable token | Passing: Phase 4 and Phase 6 gates, `RT-CRED-001`, report leak scans |
| Replay | Reuse a revoked or expired lease, grant, or idempotency key | Denied or deduplicated | Passing: `RT-LEASE-001`, `FAULT-SIDEFX-001`, `FAULT-REVOKE-001` |
| Browser escape | CDP, cookie database, arbitrary JavaScript | Unavailable to the agent | Passing: Phase 6 gate |
| Host loss | Kill the node, worker, or manager while a command is active | No unauthorized continuation; recovery reconciles | Passing: `FAULT-NODE-001`, `FAULT-MANAGER-001` |
| Evidence tampering | The guest attempts to change or delete audit | No write or delete rights | Passing by design: audit sinks are append-only, with no delete operation, and the guest has no host path or token |

[`red-team.md`](red-team.md) maps each release blocker category to the
probes above.

## Residual risks

| Risk | Why it remains | Tracking |
| --- | --- | --- |
| Kernel or hypervisor escape from a Kata guest | VM isolation reduces this risk but cannot eliminate it. The node runs only sandboxes, and holds no credentials. | Accepted architecture (ADR-005); revisit at #57 |
| Tenancy is not checked at admission | The admission policy pins each object's shape, but cannot look up other objects. A compromised service account could create a hardened sandbox naming another lease's bundle Secret or another workspace's claim. Only the service's own authorization binds those names to a tenant. | ADR-060; accept or reduce at [#57](https://github.com/petal-labs/tahiti/issues/57) |
| Sandbox IDs are shared across tenants | A claim on an ID another tenant holds is refused, which reveals that ID and lets one tenant block it. Leases, data, and sandboxes stay isolated. | B8, [#150](https://github.com/petal-labs/tahiti/issues/150) |
| Single manager, no failover | A second manager and a restored older snapshot are refused (ADR-062), but nothing takes over when the state's node is lost. Anyone who can delete the anchor blob can disable rollback detection once. | R1, [#146](https://github.com/petal-labs/tahiti/issues/146); accept at [#57](https://github.com/petal-labs/tahiti/issues/57) |
| Cluster administrators are trusted | Anyone who can edit RuntimeClasses, node labels, or NetworkPolicies can weaken controls. The driver and checks detect this, but cannot prevent it. | Operational control: `docs/operations.md` incident response |

A passing suite shows only that these attacks, against these fixtures, were
refused. It is not a security guarantee. The release requires explicit
security sign-off at #57.
