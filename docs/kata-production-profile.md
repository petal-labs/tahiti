# Kata production profile

Tahiti runs hostile, multi-tenant workloads only in Kata Containers VMs
(ADR-005). This page covers how the profile is configured, enforced, and
audited; what it is compatible with; how to upgrade it; its operating limits;
and how to qualify a cluster.

## Configuration

`KubernetesDriverConfig::new(namespace)` is the production profile, and it is
the only production configuration. It pins every Sandbox to the `kata-qemu`
RuntimeClass, and that class must name the `kata-qemu` handler.

ADR-005 approves exactly one alternative: gVisor, for credential-free local
development and comparative conformance. It needs a typed acknowledgement:

```rust
KubernetesDriverConfig::local_development_gvisor(
    namespace,
    Adr005LocalDevelopment::acknowledge_not_production(),
)
```

That profile pins every Sandbox to the `gvisor` RuntimeClass with the `runsc`
handler. Its Sandboxes are labelled `tahiti.dev/runtime-profile:
local-development`, and its audit records report `production: false`.

No string, flag, or environment variable selects a runtime. `RuntimeProfile`
has exactly these two variants, so adding runc, Firecracker, or any other
runtime needs a code change and an ADR change.

## Enforcement

Every create follows these steps, and nothing falls back to another runtime:

1. **Read the RuntimeClass.** The driver reads the profile's RuntimeClass
   from the cluster.
2. **Refuse an unproven runtime.** The create fails with
   `DriverErrorCode::RuntimeUnavailable`, and no Sandbox is created, when the
   class is:
   - missing;
   - backed by another handler, such as a `kata-qemu` class whose handler is
     `runc`;
   - unreadable.
3. **Record the decision.** The runtime decision goes to the runtime audit
   before anything is created. If the audit fails, nothing is created.
4. **Apply the existing gates.** The namespace isolation policy is checked
   and the hardened Sandbox is created, as before.

Every Sandbox carries `runtimeClassName`, `tahiti.dev/runtime-profile`, and
`tahiti.dev/runtime-class`. Status, retries, and reconciliation check all
three against the driver's profile. A Sandbox found on another runtime, or
relabelled, fails closed: it is never reported Ready and never reused.

## Runtime identity in audit

`RuntimeAuditEvent`, at version 1, records each create's runtime decision:

- `decision`: `Admitted` or `Refused`;
- `refusal`: `Missing`, `HandlerMismatch`, or `Unverified`, for a refused
  create;
- `profile`, `runtime_class`, and `expected_handler`;
- `observed_handler`: the handler the cluster's RuntimeClass named;
- `isolation`: `vm` for Kata, `user-space-kernel` for gVisor;
- `production`;
- `resource_name`: the hashed Sandbox name, with no tenant identifier.

Deployments supply a durable `RuntimeAuditSink`, passed to
`KubernetesSandboxDriver::new`.

## Compatibility

The qualified components are pinned in `runtime/components.json`:

| Component | Version |
| --- | --- |
| Kata Containers | 4.3.1, the `kata-qemu` RuntimeClass and handler |
| Agent Sandbox | v1.0.11, digest-pinned controller |
| Kubernetes | v1.34 |
| containerd | 2.4 |
| gVisor (development only) | `release-20261109.0`, the `gvisor` RuntimeClass with the `runsc` handler |

Node requirements:
- **Hardware virtualization.** `/dev/kvm` must be present. In the cloud, the
  node needs nested virtualization, such as Azure `Dsv3`.
- **The `tahiti.dev/sandbox=true:NoSchedule` taint.**
- **The network baseline.** The node must be labelled
  `tahiti.dev/network-baseline=v1` only after it has verified the deny-all
  baseline (ADR-018).
- **Dedicated sandbox nodes.** The baseline denies every pod on its node, so
  sandbox nodes run no system workloads. Keep the control plane, the Agent
  Sandbox controller, metrics-server, and CoreDNS on other nodes. On a single
  combined node, the baseline cuts those components off from the API server.
- **Removing the baseline.** kubelet requires the baseline unit, so stopping
  the baseline also stops kubelet, by design. After removing the kubelet
  drop-in, start kubelet again.

## Upgrades

Upgrade Kata, Agent Sandbox, Kubernetes, or containerd as one reviewed change:

1. Update the pin in `runtime/components.json` and the matching install
   input.
2. Drain the tainted sandbox nodes. Running sandboxes are destroyed and
   resumed later. Their workspace volumes survive, and resume reauthorizes
   (ADR-029).
3. Upgrade one node pool, then run the qualification below against it.
4. Commit the new evidence record with the pin change. Do not readmit
   production traffic to a pool whose qualification failed.

A RuntimeClass whose handler changes, or that disappears, mid-upgrade stops
new sandboxes with `RuntimeUnavailable` rather than starting them elsewhere.

## Operating limits

Measured on Azure `Standard_D8s_v3` (ADR-005):
- **Cold start:** p50 4.7 s, p95 5.0 s.
- **Memory:** about 41 MiB of pod memory per sandbox.
- **Overhead:** the RuntimeClass `overhead.podFixed`, which the qualification
  records, is charged on top of each pod's requests.

Each sandbox is limited to 1 CPU and 1 GiB of memory. Its workspace is a
1 GiB `emptyDir`, and `/tmp` is 256 MiB.

Plan node density from the measured numbers, not from container density.
Every sandbox boots its own guest kernel.

## Qualification

Qualify a cluster before it serves production, and again after every upgrade:

```sh
./scripts/qualify-kata-profile.sh <exact-kube-context> <namespace> \
  <registry>/tahiti-egress-probe@sha256:<digest> runtime/evidence/<provider>-<date>-kata-production.json
```

The script uses a private kubeconfig pinned to the named context. It runs
every step on Kata and fails on the first failure:

1. **RuntimeClass.** `kata-qemu` must exist with the `kata-qemu` handler. Its
   overhead and the node's kernel, kubelet, and containerd versions are
   recorded.
2. **Lifecycle.** The driver's live lifecycle test runs, and the runtime
   audit must show the create admitted to a verified Kata handler.
3. **Network baseline.** The deny-all egress probe runs inside a Kata guest.
4. **VM boundary.** The guest kernel must differ from the node's. The guest
   must not see `/dev/kvm`, any container runtime socket, or a
   service-account token, and the pod must report `runtimeClassName:
   kata-qemu`.
5. **Runtime conformance.** The runtime conformance matrix runs for
   `kata-qemu` alone.
6. **Threat probes.** The threat-probe registry runs.

The resulting record is the production qualification evidence, kept under
`runtime/evidence/`.

## Recorded qualification

The production profile qualified on Azure on 2026-11-19. The record is
`runtime/evidence/azure-2026-11-19-kata-production.json`.

The cluster had two `Standard_D8s_v3` nodes in West US 2: a control-plane
node for system pods, and a dedicated Kata sandbox worker that carried the
baseline, taint, and label. It ran Kubernetes v1.34.13, containerd 2.4.2,
kata-deploy 4.3.1, and flannel.

All five steps passed:
- **RuntimeClass:** `kata-qemu` is backed by the `kata-qemu` handler, with a
  pod overhead of 250m CPU and 320 MiB.
- **VM boundary:** the guest kernel, 6.18.56, differs from the node's,
  7.0.0-1020-azure. The guest saw no host device, runtime socket, or token.
- **Runtime audit:** the audit recorded the create admitted to `kata-qemu`.
- **Network baseline:** the deny-all egress probe passed inside the guest.
- **Conformance:**

  | Measure | Result |
  | --- | ---: |
  | Cold start p50 | 4,846 ms |
  | Cold start p95 | 4,901 ms |
  | Pod memory | 43 MiB |
  | Ready density | 3 |
  | Exec | 266 ms |
  | Filesystem | 292 ms |

  The headless browser check and the security invariants passed.
- **Threat probes:** passed.

The test resources were deleted after the run.
