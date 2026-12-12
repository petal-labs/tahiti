# Deployment Guide

Use this guide to prepare a Kubernetes cluster and deploy Tahiti. Tahiti is cloud-agnostic and runs on any Linux Kubernetes cluster with KVM and Kata Containers.

## Supported Versions

Pinned runtime components live in [`runtime/components.json`](../runtime/components.json):

| Component | Version / Requirement |
| --- | --- |
| Kubernetes | `>= 1.30` (with `ValidatingAdmissionPolicy` enabled) |
| Kata Containers | `4.3.1` (`RuntimeClass`: `kata-qemu`) |
| Agent Sandbox Controller | `v1.0.11` |
| Node OS | Linux with KVM, `containerd`, and `nftables` |
| Go (admission tests) | Pinned in `.go-version` |
| Rust (build) | Pinned in `rust-toolchain.toml` |

Tahiti runs hostile, multi-tenant workloads only in Kata Containers VMs (`kata-qemu`). The `gvisor` profile is for local development only and requires an explicit code-level acknowledgment (`Adr005LocalDevelopment`).

## Cluster PKI, `etcd` Secret Encryption, and Pod-Network Transport

- **Explicit kubeadm cluster PKI (`encryptionAlgorithm: ECDSA-P384`):** [`deploy/cluster/kubeadm.yaml`](../deploy/cluster/kubeadm.yaml) explicitly sets `encryptionAlgorithm: ECDSA-P384` on `ClusterConfiguration` (aligning Kubernetes CA and component certificates with `tahiti_tls::KEY_ALGORITHM`) instead of relying on kubeadm's implicit `RSA-2048` default. Kubelet serving certificates (`serverTLSBootstrap: true`) are signed by this CA and follow the same algorithm.
  - **New clusters only:** `encryptionAlgorithm` is applied during `kubeadm init`. Existing clusters retain their current CA until an explicit, planned CA rotation procedure is performed. If a legacy cluster add-on lacks P-384 support, use `RSA-3072` as the compatibility fallback.
  - **Verify after `kubeadm init`:** Inspect both the cluster CA and API server certificates on the control-plane node:
    ```sh
    openssl x509 -in /etc/kubernetes/pki/ca.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|ASN1 OID'
    openssl x509 -in /etc/kubernetes/pki/apiserver.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|ASN1 OID'
    ```
    Expected output for both certificates: `Signature Algorithm: ecdsa-with-SHA384`, `Public Key Algorithm: id-ecPublicKey`, and `ASN1 OID: secp384r1`. You can also verify from a workstation with `KUBECONFIG` set:
    ```sh
    cargo test -p tahiti-driver-k8s --test live_cluster cluster_ca_uses_pinned_encryption_algorithm -- --ignored
    ```
  - **Classical signatures today:** Cluster PKI uses classical algorithms (`ECDSA-P384`) and will track Kubernetes' upstream post-quantum signature roadmap as kubeadm adopts ML-DSA.
- **Encrypt Kubernetes Secrets at rest in `etcd`:** On every sandbox launch, `tahiti-driver-k8s` writes ephemeral guest mTLS credentials (including the guest private key) into a `tahiti-guest-<hash>` Kubernetes Secret. Production clusters should enable Kubernetes `EncryptionConfiguration` for `secrets` using a KMS v2 provider (recommended) or a 256-bit `aesgcm` key stored only on control-plane nodes (`0600`, `root:root`). Start from [`deploy/cluster/encryption-config.example.yaml`](../deploy/cluster/encryption-config.example.yaml), place it at `/etc/kubernetes/enc/encryption-config.yaml`, uncomment the `apiServer.extraArgs` / `extraVolumes` block in `deploy/cluster/kubeadm.yaml`, and re-encrypt any existing Secrets after enabling (`kubectl get secrets --all-namespaces -o json | kubectl replace -f -`).
- **Pod network encryption (Flannel VXLAN):** [`deploy/cluster/install-addons.sh`](../deploy/cluster/install-addons.sh) installs Flannel `v0.27.4` with its default unencrypted VXLAN backend. Cross-node confidentiality and integrity for Tahiti control-plane, guest-channel, and egress traffic rely on Tahiti's TLS 1.3 hybrid (`X25519MLKEM768`) mTLS on ports `7443`, `8443`, and `8444`.

## 1. Prepare Dedicated Sandbox Nodes

Run sandboxes only on dedicated worker nodes. Do not mix sandbox pods with control-plane pods or host credentials.

On each sandbox node:

1. Install `containerd`, KVM, Kata Containers (`4.3.1`), and `nftables` (see [`deploy/cluster/prepare-node.sh`](../deploy/cluster/prepare-node.sh)).
2. Install the host-level deny-all `nftables` baseline:

```sh
sudo ./deploy/node/install-sandbox-deny.sh \
  --manager <system-node-pod-cidr> \
  --proxy <system-node-pod-cidr>:8444
```

This script installs `deploy/node/tahiti-sandbox-deny.service` and a periodic check timer (`tahiti-sandbox-deny-check.timer`). It blocks all outbound traffic from sandbox pods except the control-plane guest channel (`--manager`) and egress proxy (`--proxy`).

3. Verify the ruleset on the node:

```sh
sudo ./deploy/node/verify-sandbox-deny.sh
```

4. Label and taint the sandbox node so only Tahiti sandbox pods schedule there:

```sh
kubectl label node <node> tahiti.dev/network-baseline=v1
```

## 2. Install Cluster Add-Ons and Admission Policies

1. Install the pinned Agent Sandbox CRDs and controller:

```sh
./scripts/install-agent-sandbox.sh
```

2. Create the hardened sandbox namespace (enforces Pod Security Standards `baseline` and labels the namespace):

```sh
kubectl apply -f deploy/service/sandbox-namespace.yaml
```

3. Apply the Kubernetes `ValidatingAdmissionPolicy` rules for the sandbox namespace:

```sh
kubectl apply -f deploy/service/admission.yaml
```

These admission rules limit the `tahiti` service account to creating only hardened Kata `Sandbox` resources, the read-only checksum `Job`, and Tahiti's three exact `NetworkPolicy` objects.

## 3. Qualify the Kata Production Profile

Before serving production traffic, run the Kata qualification check against your cluster:

```sh
./scripts/qualify-kata-profile.sh
```

This script verifies:

- `RuntimeClass/kata-qemu` exists and schedules on labeled sandbox nodes.
- The guest kernel differs from the host node kernel (proving VM isolation).
- Forbidden host paths (`/dev/kvm`, CRI sockets, metadata endpoints, service-account tokens) are absent inside the guest.
- Default egress is blocked.

## 4. Deploy Tahiti with Helm (Recommended)

Prepare a `values.yaml` file with:

- Your SHA-256 digest-pinned `image.reference` (`@sha256:...`).
- Digest-pinned `config.allowedImages[]` entries.
- Your TLS secret (`server.crt`, `server.key`, `client-ca.crt`; the legacy raw-manifest installer `deploy/service/install-service.sh` also accepts `tls.crt` / `tls.key` for backwards compatibility) and HMAC reference key secret.
- Workload SPIFFE `identities` and optional `egress` / `operators` sections.

Install or upgrade the chart:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  --create-namespace \
  -f values.yaml
```

See [`deploy/helm/tahiti/README.md`](../deploy/helm/tahiti/README.md) for all Helm options. For plain manifest installs without Helm, use [`deploy/service/install-service.sh`](../deploy/service/install-service.sh).

## 5. Verify the Installation

Run `tahiti doctor` inside or against the cluster:

```sh
tahiti doctor --config /etc/tahiti/config.json
```

Run the read-only cluster verification script to test Pod Security Standards, admission dry runs, and default isolation:

```sh
./scripts/verify-default-install.sh
```
