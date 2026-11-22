# ADR-017: Sandbox network isolation baseline

- Status: Accepted
- Date: 2026-11-16

## Context

Exit gate 2 requires that a sandbox running commands and file operations has no
external network path. The pod contract already disables host networking,
service-account tokens, and service links, but nothing denied pod traffic. Full
deny-all networking, with DNS, IPv6, UDP, metadata, and node and runtime
controls, is Phase 3 (#20). Phase 2 needs a baseline that is in place before any
sandbox exists and cannot be silently lost.

A per-sandbox policy was rejected. Deleting it together with its Sandbox leaves
a terminating pod unisolated during its grace period. Retaining it until the pod
is gone can leak policies when no later destroy or reap call arrives.

## Decision

- The Kubernetes driver owns one namespace NetworkPolicy,
  `tahiti-sandbox-isolation`. It selects `app.kubernetes.io/managed-by:
  tahiti`, which every sandbox pod carries. It declares `Ingress` and `Egress`
  with no rules, so it denies all traffic in both directions.
- Every create, leased or not, ensures the policy before creating the Sandbox.
  If the policy already exists, the driver verifies it and never repairs it. A
  missing selector or policy type, an added rule, or an unreadable policy fails
  the create with `internal`.
- `status` verifies the policy on every call. A sandbox is never reported, and
  so never handed out as Ready, while isolation is missing or weakened.
- The driver never deletes or relaxes the policy. The narrow manager-to-guest
  ingress rule is a second, exactly verified policy (ADR-058).
- The driver needs `create` and `get` on `networkpolicies` in its namespace.

## Consequences

NetworkPolicies are additive, and only the CNI enforces them. The namespace must
therefore be dedicated to Tahiti, with no other policy that selects its pods, on
a cluster whose CNI enforces NetworkPolicy. ADR-018 adds the node-enforced
baseline that does not depend on the CNI and proves it against bypass attempts.

A tampered policy blocks all new sandboxes in the namespace until an operator
restores it. That is the intended fail-closed outcome.
