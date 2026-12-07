# Installing Tahiti

This guide builds a Tahiti sandbox cluster and verifies it from scratch.
Every component, version, and digest is pinned. The steps were validated on
fresh Azure clusters. The substrate's record is
`runtime/evidence/azure-2026-11-20-fresh-install.json`, and the record for the
control-plane service is
`runtime/evidence/azure-2026-11-20-control-plane-service.json`.

**What this installs.**

- the hardened Kubernetes node layout;
- Kata Containers;
- the Agent Sandbox controller;
- the node-enforced deny-all network baseline;
- metrics;
- the `tahiti` control-plane service, which serves sandbox protocol 1.7
  over mutual TLS (ADR-047);
- the conformance and security suites.

The service creates and reaps sandboxes and serves their leases. Exec and
file operations reach the guest helper in each leased Kata sandbox, so every
sandbox image must provide it (ADR-058). The service also runs the egress
proxy: a sandbox that asks for `network.egress`, of an identity with egress
rules, reaches those destinations through it (ADR-059), as proven on AKS
with Kata (`runtime/evidence/azure-2026-11-23-guest-egress.json`).
The brokers are not yet part of the service; a deployment wires them as
described in [`configuration.md`](configuration.md).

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
on a timer (ADR-018). Find the node's pod range, and the pod range of every
system node the service can run on, then load the baseline on that node:

```sh
kubectl get node <sandbox-node> -o jsonpath='{.spec.podCIDR}'
kubectl get node <system-node> -o jsonpath='{.spec.podCIDR}'
```

```sh
sudo ./deploy/node/install-sandbox-deny.sh --pod-cidr <pod-cidr> --pod-interface 'veth*' --pod-interface cni0 \
  --manager <system-node-pod-cidr> --proxy <system-node-pod-cidr>:8444
```

`--manager` admits TCP from the service's nodes to the guest helper port,
7443, of each sandbox pod, and nothing else (ADR-058). Pass exactly the system
nodes' pod ranges, never a range that holds another sandbox node. Without it
the service cannot reach any guest, and exec and file operations refuse.

`--proxy` admits TCP from each sandbox pod to the egress proxy, port 8444 of
the service's pod, and nothing else (ADR-059). Pass the same ranges. Without
it, no guest reaches the proxy and every egress attempt is denied.

Only after it reports `Baseline loaded and verified`, mark the node as
attested. The production driver schedules sandboxes only on attested nodes.

```sh
kubectl label node <sandbox-node> tahiti.dev/network-baseline=v1
```

Then create the namespace Tahiti's driver will use for sandboxes. It
enforces the `baseline` Pod Security Standard (ADR-060):

```sh
kubectl apply -f deploy/service/sandbox-namespace.yaml
```

## Install the control-plane service

The service runs as one replica on a system node, never on a sandbox node.
It runs non-root, read-only, with every capability dropped. Its account can
only:
- create, read, and delete Sandboxes, and read or create the isolation
  policy, in `tahiti-sandboxes`;
- read, create, and update workspace claims, create and delete their
  checksum jobs, and list pods, in `tahiti-sandboxes` (ADR-056, ADR-057). It
  can never delete a claim;
- create, replace, and delete each lease's guest bundle Secret, and create
  or verify the guest ingress and egress policies, in `tahiti-sandboxes`
  (ADR-058, ADR-059). It can never read a Secret;
- read the `kata-qemu` RuntimeClass, and read storage classes and
  persistent volumes.

From that account, the cluster admits in `tahiti-sandboxes` only Tahiti's
own Sandboxes, checksum Jobs, and network policies, field by field
(`deploy/service/admission.yaml`, ADR-060). `install-service.sh` applies
these validating admission policies before the account exists. It refuses
a sandbox namespace that does not enforce `baseline`.

1. **Build its image** on a build host from the repository root, and import
   it on the system node, as for the probe image below. Deploy it by its
   manifest digest:

   ```sh
   docker build -f deploy/images/tahiti/Containerfile -t registry.tahiti.test/tahiti:candidate .
   ```

2. **Create its namespace**, which enforces the restricted Pod Security
   Standard:

   ```sh
   kubectl apply -f deploy/service/namespace.yaml
   ```

3. **Install its TLS material** from your workload PKI. The PKI is the
   deployment's: Tahiti generates no key. You need:
   - a server certificate and key that name the address clients use, such
     as `tahiti.tahiti-system.svc`;
   - the CA that issues workload certificates. Each workload certificate
     carries exactly one SPIFFE ID as its only URI SAN.

   ```sh
   kubectl -n tahiti-system create secret generic tahiti-tls --from-file=tls.crt=<server chain> --from-file=tls.key=<server key> --from-file=client-ca.crt=<workload CA>
   ```

   Then install the deployment reference key, which keys the path
   references in file audit (ADR-043). Use the key the brokers already
   use. If this deployment has none yet, generate one and give the same
   file to the brokers:

   ```sh
   head -c 32 /dev/urandom > reference.key
   kubectl -n tahiti-system create secret generic tahiti-reference-key --from-file=reference.key=reference.key
   shred -u reference.key
   ```

4. **Write its configuration.** Start from
   `deploy/service/config.example.json`. Bind each workload's SPIFFE ID to
   its tenant, workspace, and run, and keep the file paths as they are. To
   let a workload's sandboxes reach destinations, list them in its
   binding's `egress` rules; without rules, no sandbox of it gets egress.
   The egress proxy verifies destinations against the same roots file as
   the workspace volumes.
   [`configuration.md`](configuration.md#service) lists every field and
   bound. Then load it:

   ```sh
   kubectl -n tahiti-system create configmap tahiti-config --from-file=config.json=<config.json>
   ```

5. **Set up its workspace volumes** (ADR-056, ADR-057). Production refuses
   to start without them. Each sandbox mounts its workspace's encrypted
   claim at `/workspace`. In Azure:
   - a Key Vault with purge protection, holding an RSA key per workspace key;
   - a Disk Encryption Set per key, whose identity has `Key Vault Crypto
     Service Encryption User` on the vault, and on which the cluster's
     identity has `Reader`;
   - a user-assigned managed identity with `Key Vault Reader` on the vault,
     federated with `system:serviceaccount:tahiti-system:tahiti` through the
     cluster's OIDC issuer.

   In the cluster, a storage class per key on `disk.csi.azure.com`, naming
   its Disk Encryption Set in `diskEncryptionSetID`, with `reclaimPolicy:
   Retain` and `volumeBindingMode: WaitForFirstConsumer`. Then write the disk
   catalog (namespace `tahiti-sandboxes`) and the key catalog, as
   [`configuration.md`](configuration.md#workspace-volumes) and
   [`configuration.md`](configuration.md#key-vault-keys) describe, and load
   them with the roots trusted for Key Vault and Entra, and a fresh record
   key:

   ```sh
   kubectl -n tahiti-system create configmap tahiti-volumes --from-file=disk-catalog.json=<disk catalog> --from-file=key-catalog.json=<key catalog> --from-file=roots.pem=<public roots>
   head -c 48 /dev/urandom > record.key
   kubectl -n tahiti-system create secret generic tahiti-volume-key --from-file=record.key=record.key
   shred -u record.key
   ```

   The checksum job runs as root with only `DAC_OVERRIDE`, on its claim
   mounted read-only. The sandbox namespace's `baseline` level admits it
   (ADR-060).

6. **Create its state directory** on the system node that holds its lease
   state and audit:

   ```sh
   sudo install -d -o 65532 -g 65532 -m 0700 /var/lib/tahiti
   ```

7. **Install it**, with the managed identity's client ID:

   ```sh
   ./deploy/service/install-service.sh "$(kubectl config current-context)" <image@sha256:...> <system-node> <client-id>
   ```

The script refuses a tag, a sandbox node, a malformed client ID, or missing
TLS material, configuration, or workspace volume files. The service itself refuses to start until it has proven its
TLS material, its identity bindings, its audit files, the Kata RuntimeClass
and namespace isolation, and its lease state. Its logs name the first
failure; they never name a path, identity, or secret.

Lease state and audit live on that node's local volume. Back them up as in
[`operations.md`](operations.md#backup-and-restore), and ship the audit files
to your external store.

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

To run the client checks, also install the pinned Go toolchain, verified
against its SHA-256:

```sh
curl -fsSL -o go.tar.gz https://go.dev/dl/go1.27.1.linux-amd64.tar.gz
echo '63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445  go.tar.gz' | sha256sum -c
sudo tar -C /usr/local -xzf go.tar.gz && rm go.tar.gz
```

Then run, in order:

```sh
./scripts/verify-default-install.sh "$(kubectl config current-context)" tahiti-sandboxes production
./scripts/qualify-kata-profile.sh "$(kubectl config current-context)" tahiti-sandboxes <probe image@sha256:...> <qualification.json>
cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json
cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json
cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json
```

Then run both protocol clients against the deployed service. Each one
exercises all nine operations, a second tenant, a lease conflict, and an
unbound identity. The variables they need are listed in
`crates/tahiti-client/tests/live_service.rs`: the service URL and CA, three
workload identities (two tenants and one unbound principal), a digest-pinned
sandbox image that provides the guest helper, and a unique run suffix. Build
that image from `deploy/images/guest-conformance/Containerfile`.

```sh
cargo test -p tahiti-client --test live_service -- --ignored
(cd protocol/go && go test ./client -run TestEveryOperationAgainstTheDeployedService -v)
```

Then run the guest conformance suite in a sandbox of the same image. It also
needs a kubeconfig for the cluster, which it uses only to read the sandbox's
pod and bundle Secret and to start a short-lived outsider pod on the node
named by `TAHITI_LIVE_OUTSIDER_NODE`, one of the service's nodes. The
variables are listed in `crates/tahiti-client/tests/live_guest.rs`.

```sh
cargo test -p tahiti-client --test live_guest -- --ignored --nocapture
```

Each check fails closed:

1. **Default install.** Confirms nothing is granted by default (see below),
   that the service is one hardened, digest-pinned replica off the sandbox
   nodes, and that its account can do exactly what the driver needs.
2. **Kata qualification.** Creates real sandboxes through the production
   driver. It proves their Kata VM boundary and their deny-all egress, then
   runs the runtime conformance matrix and the threat probes.
3. **Red-team and recovery suites.** Attack the boundaries across tenants,
   and inject faults into them.
4. **Protocol clients.** Prove the deployed service end to end, the guest
   helper's data plane in Kata included.

The installation is ready only when all of these checks pass.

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
