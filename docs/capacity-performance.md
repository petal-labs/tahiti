# Capacity and performance

This report measures both runtime profiles on one dedicated node:

- the ADR-005 production profile, `kata-qemu`;
- the ADR-005 local-development gVisor tier, labelled non-production.

It measures start-up, exec, filesystem, browser, density, CPU, memory,
throughput, and cost. The machine-readable record is
`runtime/evidence/azure-2026-11-19-capacity.json`. It was captured at commit
`2e4b9da` by `scripts/benchmark-capacity.sh`.

## Environment

| Item | Value |
| --- | --- |
| Provider, region | Azure, West US 2 |
| Sandbox node | One dedicated `Standard_D8s_v3`: 8 vCPU, 32 GiB, nested virtualization |
| Node software | Ubuntu 24.04.5 LTS, kernel 7.0.0-1020-azure, containerd 2.4.2, Kubernetes v1.34.13 |
| Runtimes | Kata 4.3.1 (`kata-qemu`, pod overhead 250m CPU and 320 MiB), gVisor `release-20261109.0` (`runsc`, no overhead) |
| Control plane | A separate `Standard_D4s_v3`, running Agent Sandbox v1.0.11, Metrics Server 0.9.1, and the benchmark |
| Price | $0.384 per hour, Azure Retail Prices API, pay-as-you-go Linux list price for D8s v3 |

The benchmark ran on the control-plane node, so exec times include the
Kubernetes API and kubelet path inside the cluster network, but no internet
round trip.

## Security controls during measurement

Every control stayed enabled throughout:

- Every sandbox was created through the production `KubernetesSandboxDriver`.
- The driver verified each profile's RuntimeClass handler before each create,
  with no fallback.
- The deny-all `NetworkPolicy` was in place.
- The node's nftables deny-all baseline was loaded and verified.
- Each sandbox kept its hardened manifest and its resource limits: 100m CPU
  and 128 MiB requested, 1 CPU and 1 GiB maximum.

Before measuring anything on a sandbox, the harness re-read its live pod and
checked:

- its runtime class;
- that it had no host namespaces, host paths, privilege, or service-account
  token;
- that it had a read-only root, dropped capabilities, and CPU and memory
  limits.

That check ran 84 times for Kata and 94 times for gVisor, and passed every
time.

The benchmark configuration cannot weaken any of this. Its schema has no
field for a runtime class, resources, or security settings. gVisor runs only
with the ADR-005 acknowledgment that it is not a production tier.

## Results

All times are in milliseconds, as nearest-rank percentiles.

| Measurement | Samples | Kata p50 | Kata p95 | Kata p99 | gVisor p50 | gVisor p95 | gVisor p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold start: create until `Ready`, nothing else running | 30 | 4,890 | 5,007 | 5,013 | 1,883 | 1,991 | 2,025 |
| Warm start: create until `Ready`, beside a running sandbox | 30 | 4,896 | 4,994 | 4,998 | 1,877 | 1,998 | 2,003 |
| Exec: `/bin/true` through the Kubernetes exec API | 200 | 161 | 180 | 195 | 163 | 180 | 191 |
| Filesystem: 16 MiB synced write to the workspace volume | 50 | 218 | 252 | 279 | 319 | 364 | 390 |
| Browser: fresh headless browser until DevTools answers | 30 | 1,102 | 1,192 | 1,532 | 1,612 | 1,725 | 1,739 |

**Filesystem throughput** is the 16 MiB synced write divided by its time.
Kata reached 72 MiB/s at p50, ranging from 57 to 79. gVisor reached 48 MiB/s
at p50, ranging from 40 to 79.

| Capacity | Kata | gVisor |
| --- | ---: | ---: |
| Ready sandboxes, 32 requested | **22** | 32 |
| Time until all of them were ready | 18,131 ms | 6,494 ms |
| Provisioning throughput | 72.8 sandboxes/min | 295.7 sandboxes/min |
| Node memory per co-resident idle sandbox | 213 MiB | 25 MiB |
| Node CPU per co-resident idle sandbox | 19 millicores | 16 millicores |
| One idle sandbox, as its runtime reports it | 39m CPU, 1 MiB | 69m CPU, 3 MiB |
| List-price cost per sandbox-hour | $0.0175 | $0.012 |
| Node time for 1,000 sequential cold starts | $0.52 | $0.20 |

**Node versus runtime figures.** The node figures are the node's own
increase with the ready sandboxes running, after the metrics settled. For
Kata they include each VM. The runtime's own figure does not, because the
metrics API reports a Kata pod's use from inside its guest.

**gVisor cost.** gVisor's cost per sandbox-hour uses the 32 sandboxes the run
requested, not its capacity. It is not a production tier at any price.

### Findings

- **Kata density is bounded by CPU requests, not by use.** Each Kata sandbox
  reserves 350m CPU: the manifest's 100m request plus the RuntimeClass's 250m
  pod overhead. The node allocates 8,000m and its system pods request 100m,
  so 7,900m ÷ 350m = 22. That is exactly the measured density. The other
  ten sandboxes stayed pending. Memory would allow about 71, at 128 MiB
  requested plus 320 MiB overhead. Measured node use per idle sandbox is far
  below both reservations.
- **Warm starts are no faster than cold starts on Kata.** Every sandbox boots
  its own VM and guest kernel, so a running neighbour shares nothing that
  shortens start-up. A warm pool of pre-booted sandboxes is the only way to
  hide the roughly 5-second boot.
- **Exec costs about the same under both runtimes.** At p50 the gap is
  2 ms. The Kubernetes exec path dominates the cost, not the runtime.
- **Kata is faster for synced writes and browser launch than gVisor.** Its
  guest kernel serves the workspace volume and browser start-up directly.
  gVisor intercepts those system calls.
- **Cold start matches ADR-005's 2026-11-16 measurement.** That run measured
  4,738 ms p50 and 4,963 ms p95; this one measured 4,890 ms and 5,007 ms.

## Mapping to ADR-005

ADR-005 requires Kata for hosted production, rejects automatic fallback, and
accepts Kata's measured cost for the stronger boundary. These results confirm
that decision and quantify its cost:

- Against gVisor, Kata starts 2.6 times slower and uses about 8.6 times more
  node memory per idle sandbox.
- At the default resource requests, Kata fits 22 sandboxes per D8s v3 node,
  against gVisor's 79 by requests.

Nothing here justifies a weaker hosted tier. Performance evidence cannot
relax isolation; that needs explicit user approval and a separate ADR. gVisor
remains approved only for credential-free local development and comparison.

## Operational thresholds

These thresholds are derived from the measurements above. They size and
monitor the production profile on this node type; they are not
service-level objectives.

| Threshold | Value | Basis |
| --- | --- | --- |
| Sandboxes per D8s v3 node | 22 | `floor((allocatable CPU − system requests) ÷ (100m + 250m))`. Recompute it for other node sizes, or if requests or Kata overhead change. |
| Scale out the sandbox pool | At 20 of 22 sandboxes on a node, about 90% of CPU requests | One full node takes about 18 seconds to provision once capacity exists. |
| Create-to-ready timeout | At least 30 s | The cold-start p99 was 5.0 s; 30 s leaves margin for node contention and image pulls. |
| Cold-start alert | p95 above 7.5 s for Kata | 1.5 times the measured p95. |
| Exec latency alert | p99 above 400 ms | About 2 times the measured p99 of 195 ms. |
| Synced-write throughput alert | p50 below 36 MiB/s for 16 MiB writes | Half the measured 72 MiB/s. |
| Browser launch alert | p99 above 3 s | About 2 times the measured p99 of 1,532 ms. |
| Node memory headroom | 213 MiB per idle Kata sandbox, 448 MiB reserved | Memory is not the binding limit at default requests. |

## Reproducing

1. Build a dedicated, credential-free cluster:
   - one sandbox node of the size above, with nested virtualization;
   - containerd 2.4.2 and Kubernetes v1.34.13;
   - the Kata 4.3.1 `kata-deploy` chart on the sandbox node only, with its
     node selector passed as a string;
   - the complete gVisor `release-20261109.0` archive, verified against its
     SHA-512. This includes `gvisor-bin/`, which `runsc` runs its sentry
     from. The archive is registered with containerd as `runsc`, alongside a
     `gvisor` RuntimeClass.
2. On the control plane, which must not be the sandbox node, install:
   - Metrics Server 0.9.1;
   - Agent Sandbox through `scripts/install-agent-sandbox.sh`.

   Then load `deploy/node` on the sandbox node. Taint and label it
   (`tahiti.dev/sandbox=true:NoSchedule`, `tahiti.dev/network-baseline=v1`)
   before any other workload can schedule there. The deny-all baseline blocks
   pod-network egress, so a controller placed on that node cannot reach the
   API server.
3. Build `deploy/images/bench-workload` and `deploy/images/bench-browser`.
   Load them on the sandbox node, and pin each by its manifest digest.
4. From a host inside the cluster network, run:

   ```sh
   cargo test -p tahiti-bench --all-targets
   ./scripts/benchmark-capacity.sh <exact-kube-context> tahiti-bench \
     <workload image@sha256:...> <browser image@sha256:...> westus2 Standard_D8s_v3 <evidence.json>
   ./tests/capacity_contract.sh
   ```

The script fails closed in each of these cases:

- the kube context cannot be pinned;
- an image is not digest-pinned;
- a RuntimeClass is missing or backed by another handler;
- there is not exactly one attested node;
- metrics are unavailable;
- the list price is ambiguous;
- any sandbox fails its control check.

The benchmark destroys every sandbox it creates, including on failure.
