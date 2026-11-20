# ADR-005: Runtime selection

- Status: Accepted
- Date: 2026-11-16
- Amended: 2026-11-19 (enforced runtime profiles, issue #52)

## Decision

Kata Containers is the production default for hostile, multi-tenant workloads
because it supplies a separate guest kernel and hardware-backed VM boundary.
The declared production RuntimeClass is `kata-qemu`. No automatic fallback to
gVisor, runc, or another weaker runtime is permitted; an unavailable class is a
hard provisioning error before any Sandbox is created.

gVisor's `gvisor` RuntimeClass is approved only for comparative conformance and
a clearly marked local developer mode. That mode is credential-free, cannot use
production endpoints, is not production-safe, and requires explicit selection.
No lower-isolation hosted tier is approved by this ADR.

### Enforcement

The Kubernetes driver enforces this decision in code:
- **Two profiles.** `RuntimeProfile` has exactly two variants:
  - `Production`: the `kata-qemu` RuntimeClass and `kata-qemu` handler, and
    the default;
  - `LocalDevelopmentGvisor`: the `gvisor` RuntimeClass and `runsc`
    handler, selectable only with the typed
    `Adr005LocalDevelopment::acknowledge_not_production()`.
- **No string configuration.** No string configuration selects a runtime.
- **Preflight on every create.** Each create reads the profile's
  RuntimeClass. A missing class, an unreadable class, or a class whose
  handler is not the profile's fails with `RuntimeUnavailable` before any
  Sandbox exists.
- **Labelled sandboxes.** Sandboxes carry their profile and class labels. One
  found on another runtime, or relabelled, fails closed.
- **Runtime audit.** Every create's runtime identity is recorded before the
  Sandbox is created: profile, class, expected and observed handler,
  isolation boundary, and whether it is production. If the audit fails,
  nothing is created.

Configuration, compatibility, upgrades, operating limits, and the live
qualification procedure are in `docs/kata-production-profile.md`.

The enforced production profile qualified on Azure on 2026-11-19. The record
is `runtime/evidence/azure-2026-11-19-kata-production.json`. The run covered
lifecycle, the deny-all baseline, the VM boundary and runtime audit, the Kata
conformance matrix, and the threat probes. It used a dedicated sandbox
worker.

## Evidence

The 2026-11-16 Azure matrix used a `Standard_D8s_v3` node in West US 2 with
Kubernetes v1.34.13 and containerd 2.4.2. Both runtimes sustained three ready
sandboxes and passed hardened Pod inspection, direct exec/filesystem probes,
and the pinned headless-browser check.

| Runtime | Cold start p50 | Cold start p95 | Pod memory | Exec | Filesystem |
| --- | ---: | ---: | ---: | ---: | ---: |
| `kata-qemu` | 4,738 ms | 4,963 ms | 41 MiB | 217 ms | 238 ms |
| `gvisor` | 2,786 ms | 2,870 ms | 295 MiB | 202 ms | 232 ms |

Kata booted guest kernel 6.18.56, distinct from host kernel
7.0.0-1017-azure. The machine-readable record is
`runtime/evidence/azure-2026-11-16.json`.

Pinned inputs are Agent Sandbox v1.0.11, Kata 4.3.1, and gVisor
`release-20261109.0`; immutable commits, manifest checksum, and image digests are
in `runtime/components.json`.

### Capacity and performance

The 2026-11-19 capacity run measured both profiles with every control enabled.
The production profile:

- started in 4,890 ms at p50, 5,007 ms at p95, and 5,013 ms at p99;
- fit 22 sandboxes on a `Standard_D8s_v3`;
- cost $0.0175 per sandbox-hour at list price.

Density is bounded by the 100m CPU request plus Kata's 250m pod overhead.

gVisor started 2.6 times faster and fit 32 or more sandboxes, but it stays a
non-production tier. The results, their mapping to this decision, and the
operational thresholds are in
[`docs/capacity-performance.md`](../capacity-performance.md). The evidence is
`runtime/evidence/azure-2026-11-19-capacity.json`.

## Consequences

Production remains fail-closed when Kata is absent. gVisor can provide useful
local compatibility evidence without becoming an implicit hosted fallback.
The measured Kata cost is accepted for the stronger hosted boundary. Weakening
isolation still requires explicit user approval and a separate ADR update.
