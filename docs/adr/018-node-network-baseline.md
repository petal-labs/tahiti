# ADR-018: Node-enforced network deny-all baseline

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-007 requires default-deny networking enforced at the host or node
boundary. The ADR-017 NetworkPolicy depends on the CNI, which may not
enforce it, may be replaced, and may not cover IPv6 link-local traffic. A
hostile guest can try TCP, UDP, raw sockets, IPv6, alternate DNS servers,
metadata endpoints, direct IP addresses, and other pods on the same bridge.
The baseline must hold when higher-level components, such as the egress proxy
planned in #21, are unavailable. It must also fail closed when its own
enforcement breaks.

## Decision

### Enforcement point

Sandboxes run only on dedicated nodes. Each sandbox node loads a pinned
nftables ruleset (`deploy/node/render-sandbox-deny.sh`) that does not depend
on the CNI:

- `inet tahiti_sandbox_deny`:
  - The forward hook drops every packet from or to the node's pod CIDRs
    (IPv4 and IPv6) and every packet arriving on a pod interface.
  - The input hook drops every packet from a pod CIDR or pod interface to
    the node itself, which covers node DNS, metadata proxies, kubelet, and
    IPv6 link-local addresses.
- `bridge tahiti_sandbox_deny`: drops IP traffic between pods on a shared
  bridge, so pods cannot reach each other laterally.
- The rules match addresses and interfaces, not ports or protocols, so they
  cover TCP, UDP, ICMP, raw IP, and every DNS server alike.
- The ruleset contains only drop rules. In nftables, a drop in any base chain
  is final, so CNI or kube-proxy accept rules in other tables cannot re-admit
  the traffic.
- Address sets come from the node's pod CIDRs. Interface globs, such as
  `veth*`, `cali*`, `lxc*`, or the CNI bridge, come from the operator. Both
  layers are proven independently.

### Placement and fail-closed behavior

- The installer installs files only after the ruleset renders from validated
  input and parses.
- `tahiti-sandbox-deny.service` loads the ruleset before networking and
  kubelet, and verifies it. A kubelet drop-in `Requires=` that unit, so a node
  whose ruleset fails to load or verify runs no pods.
- Verification is exact. The pinned file is loaded into a throwaway network
  namespace, and nft's canonical listing of it must equal the live tables.
  Any removed, added, or altered rule, set element, hook, or priority fails
  verification.
- A timer re-verifies every 10 seconds and reloads the pinned file after any
  external change.
- The operator taints the node `tahiti.dev/sandbox=true:NoSchedule` and labels
  it `tahiti.dev/network-baseline=v1` only after a verified install. The driver
  renders sandbox pods with that `nodeSelector` and a toleration for that taint
  only. Status fails closed if the selector is missing or changed, or if the
  pod has `affinity` or `nodeName`, so no sandbox runs on an unattested node.
- The ADR-017 namespace NetworkPolicy remains as a second, independent layer.

### Proxy independence

Without `--proxy`, the baseline has no exceptions, so it is fully active
whether or not any proxy exists. ADR-019 adds the single reviewed exception:
TCP to exactly the proxy's address and port, plus established replies. Since
ADR-059 the address may be the pod range of the nodes the tahiti service
runs on, since the proxy runs in its pod; a range is never `/0` and never
admits a sandbox pod. A proxy outage therefore leaves guests with no egress
at all.

### DG-04: package installation

Package installation from a guest uses only pinned mirrors or explicitly
allowlisted destinations, reached through the authenticated egress proxy
(#21–#23). Broad internet access requires an explicit, signed, per-workspace
grant with its own threat review. Until those exist, guests have no package
egress at all.

### Evidence

- **CI fixture** (`tests/network_baseline_fixture.sh`, job "Network deny-all
  baseline"): a network namespace wired like a CNI pod. A control run of
  `tahiti-egress-probe` must reach external TCP and UDP DNS, node DNS and TCP
  on both families, an emulated metadata address, raw ICMP on both families,
  and a bridged peer. With the ruleset loaded, the CIDR layer alone, the full
  ruleset, link-local, bridged lateral traffic, reloads, verifier tamper
  detection, repair, and staged installs are each proven.
- **Live** (`live_egress.rs`, opt-in): runs the same probe with
  `--expect denied --defaults` inside a Kata sandbox on an attested node.

## Consequences

Sandbox nodes must not run firewall managers that flush the nftables ruleset,
such as firewalld or ufw. After an external flush or edit, the gap lasts until
the next re-verification, at most about 10 seconds, and a failed repair is
reported by the check unit. Kubelet probes and any node-initiated connection
into sandbox pods are also blocked; sandbox pods define no probes. The
manager-to-guest ingress is one explicit exception, `--manager`, matched on
the manager's source range and the guest port (ADR-058).
