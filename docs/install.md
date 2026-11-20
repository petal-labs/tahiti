# Installing Tahiti

This guide builds a Tahiti sandbox cluster and verifies it from scratch.
Every component, version, and digest is pinned. The steps were validated on a
fresh Azure cluster; that record is
`runtime/evidence/azure-2026-11-20-fresh-install.json`.

**What this installs.** The guide installs Tahiti's sandbox substrate:

- the hardened Kubernetes node layout;
- Kata Containers;
- the Agent Sandbox controller;
- the node-enforced deny-all network baseline;
- metrics;
- the conformance and security suites.

Tahiti's control-plane components are libraries today: the lease manager, the
driver, the brokers, and the egress proxy. A deployable control-plane service
that serves the sandbox protocol is not yet available (blocker B1 in
[`release-blockers.md`](release-blockers.md)). Until it is, an embedding
service wires those components together, as described in
[`configuration.md`](configuration.md).

## Supported topology

| Role | Count | Requirements |
| --- | --- | --- |
| System node | 1 or more | Runs the control plane, Agent Sandbox, Metrics Server, and CoreDNS. On a small cluster the control-plane node is the system node. Nothing on it runs agent workloads. |
| Sandbox node | 1 or more | Runs only sandboxes. Requires hardware virtualization (`/dev/kvm`), x86-64, Ubuntu 24.04, and a dedicated, credential-free host. Validated on Azure `Standard_D8s_v3`, which has nested virtualization. |

Production sandbox nodes must run Kata: the `kata-qemu` RuntimeClass, with
VM isolation (ADR-005). An unavailable runtime is a hard error; there is no
fallback. gVisor is for credential-free local development only. It is never
installed on a production cluster, and Tahiti never selects it unless you
explicitly configure the local-development profile.

Supported versions and their status are in
[`compatibility.md`](compatibility.md).

## Prepare every node

On each node, as a user with `sudo`, from a checkout of this repository:

```sh
./deploy/cluster/prepare-node.sh
```

The script does the following:

- installs the pinned containerd, kubelet, kubeadm, kubectl, and CNI packages
  from their signed vendor repositories, and holds them at those versions;
- configures the systemd cgroup driver;
- loads the kernel modules the CNI and Kata's VMs need.

On a development cluster only, add `--gvisor` on sandbox nodes. That installs
the gVisor release, verified against its pinned SHA-512.

## Create the cluster

On the first system node, using `deploy/cluster/kubeadm.yaml`, which enables
kubelet serving certificates:

```sh
sudo kubeadm init --config deploy/cluster/kubeadm.yaml
mkdir -p ~/.kube
sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" /etc/kubernetes/admin.conf ~/.kube/config
```

The admin kubeconfig holds cluster-admin credentials. Keep it on the system
node, readable only by the operator. Never copy it onto a sandbox node.

On a small cluster, where the control-plane node is also the system node,
allow system workloads on it:

```sh
kubectl taint node "$(hostname)" node-role.kubernetes.io/control-plane:NoSchedule-
```

Join each sandbox node. To do that:

1. Print a short-lived join command on the system node:

   ```sh
   kubeadm token create --ttl 30m --print-join-command
   ```

2. Run that command on each sandbox node with `sudo`. Pass it over your
   operator channel; never commit or log it.
3. Taint every sandbox node, and mark it as a Kata host, **before** installing
   any add-on, so that no controller can ever be scheduled there:

   ```sh
   kubectl taint node <sandbox-node> tahiti.dev/sandbox=true:NoSchedule
   kubectl label node <sandbox-node> katacontainers.io/kata-runtime-host=true
   ```

Each kubelet requests a serving certificate. Review each request and approve
it only if it names a node you joined:

```sh
kubectl get csr -o custom-columns=NAME:.metadata.name,SIGNER:.spec.signerName,REQUESTOR:.spec.username,CONDITION:.status.conditions[0].type
kubectl certificate approve <csr-name>
```

Approve only `kubernetes.io/kubelet-serving` requests whose requestor is
`system:node:<a node you joined>`.

## Install the runtimes and add-ons

From the system node:

```sh
./deploy/cluster/install-addons.sh "$(kubectl config current-context)"
```

The script installs the following, each checked against a pinned SHA-256
with every image pinned by digest:

- the flannel pod network;
- Metrics Server, which verifies kubelet certificates;
- Helm;
- Kata 4.3.1, through its chart, on the labelled sandbox nodes only;
- Agent Sandbox, through `scripts/install-agent-sandbox.sh`.

The Kata installer's dispatcher, its only component that holds credentials,
runs on the control plane.

On a development cluster, add `--gvisor-development` to register the
`gvisor` RuntimeClass.

## Attest and isolate sandbox nodes

Each sandbox node loads the pinned nftables deny-all ruleset, and verifies it
on a timer (ADR-018). Find the node's pod range, then load the baseline on
that node:

```sh
kubectl get node <sandbox-node> -o jsonpath='{.spec.podCIDR}'
```

```sh
sudo ./deploy/node/install-sandbox-deny.sh --pod-cidr <pod-cidr> --pod-interface 'veth*' --pod-interface cni0
```

Only after it reports `Baseline loaded and verified`, mark the node as
attested. The production driver schedules sandboxes only on attested nodes.

```sh
kubectl label node <sandbox-node> tahiti.dev/network-baseline=v1
```

Then create the namespace Tahiti's driver will use for sandboxes:

```sh
kubectl create namespace tahiti-sandboxes
```

## Build the guest probe image

Live qualification runs a probe inside a Kata sandbox. Build the image from
the repository root on a build host, and import it on each sandbox node. Then
use it by its manifest digest, never by tag:

```sh
docker build -f deploy/images/egress-probe/Containerfile -t registry.tahiti.test/tahiti-egress-probe:qualification .
```

In production, push images to your registry, and admit them only with signed
provenance (ADR-044).

## Verify the installation

Every verification runs from a system node with this repository. Install a
C toolchain, which the Rust crates link with. Then install the pinned Rust
toolchain through the versioned `rustup-init`, verified against its SHA-256:

```sh
sudo apt-get install -y build-essential pkg-config
curl -fsSL -o rustup-init https://static.rust-lang.org/rustup/archive/1.29.3/x86_64-unknown-linux-gnu/rustup-init
echo 'b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55  rustup-init' | sha256sum -c
chmod 0755 rustup-init && ./rustup-init -y --default-toolchain none --profile minimal && rm rustup-init
```

Then run, in order:

```sh
./scripts/verify-default-install.sh "$(kubectl config current-context)" tahiti-sandboxes production
./scripts/qualify-kata-profile.sh "$(kubectl config current-context)" tahiti-sandboxes <probe image@sha256:...> <qualification.json>
cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json
cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json
cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json
```

Each check fails closed:

1. **Default install.** Confirms nothing is granted by default (see below).
2. **Kata qualification.** Creates real sandboxes through the production
   driver. It proves their Kata VM boundary and their deny-all egress, then
   runs the runtime conformance matrix and the threat probes.
3. **Red-team and recovery suites.** Attack the boundaries across tenants,
   and inject faults into them.

The installation is ready only when all five checks pass.

## Secure defaults

A fresh installation grants nothing. `scripts/verify-default-install.sh`
checks the cluster, and `crates/tahiti-red-team/tests/secure_defaults.rs`
checks the components.

| Default | Checked by |
| --- | --- |
| No egress destination: every destination is denied until an allow rule names it | `the_default_egress_policies_allow_no_destination`; the deny-all baseline and isolation policy |
| No connector entitlement or credential: an empty broker policy and credential catalog authorize nothing | `a_default_broker_has_no_connector_entitlement_or_credential`; no secrets or role bindings in the sandbox namespace |
| No privileged guest: `kata-qemu`, unprivileged, no privilege escalation, every capability dropped, read-only root | `the_default_sandbox_is_vm_isolated_unprivileged_and_mounts_no_host_path`; live pod checks |
| No writable host mount: no host paths, no host namespaces, no service-account token | Same test; `verify-default-install.sh` |
| No cross-workspace sharing: no memory namespace is bound, and none can be bound for two tenants; a volume attaches only with its own workspace key | `no_memory_namespace_is_bound_or_shareable_across_tenants_by_default`, `no_workspace_volume_attaches_without_its_own_configured_key`; red-team `RT-FS-001` |

Every relaxation is explicit, scoped, and audited configuration
([`configuration.md`](configuration.md)).
