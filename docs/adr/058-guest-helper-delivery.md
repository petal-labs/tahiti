# ADR-058: Delivering the guest helper into a leased sandbox

- Status: Accepted
- Date: 2026-11-22

## Context

The guest helper (`tahiti-guest`, ADR-012 to ADR-016) serves exec and file
operations over mutual TLS bound to one lease. It was proven only in
process. On Kubernetes no helper ran in a sandbox, so the service used
`NoGuestHelper` and the data plane refused (release blocker B3, issue #79).

Four facts shape the design:
- **The workload image is the client's.** Exec runs commands in the
  workload's own filesystem, so the helper must run in the workload
  container, not beside it.
- **The pod needs its bundle to start.** A Secret volume that does not exist
  holds the pod in `ContainerCreating`, so the bundle must exist before the
  sandbox does. The service, not the guest, holds the guest authority, and
  it lives only in that process (ADR-012).
- **The kubelet owns secret files.** With the pod's `fsGroup`, a secret file
  is owned by root and group-owned by the `fsGroup`, and the kubelet adds
  group read. ADR-012's owner-only rule would refuse it.
- **Both network layers deny everything.** The namespace isolation policy
  (ADR-017) and the node nftables baseline (ADR-018) deny all ingress to a
  sandbox pod. ADR-018 reserved one exception for this: the manager's source
  and the guest port.

## Decision

### The image provides the helper, and the driver runs it

Every leased sandbox's container command is exactly:

```text
/usr/local/bin/tahiti-guest --bundle /run/tahiti/guest/bundle.json \
  --workspace /workspace --listen 0.0.0.0:7443
```

The image's own entrypoint never runs. A workload image must provide the
helper at that path, usually by building `FROM` the base guest image in
`deploy/images/guest/Containerfile`. An image without it never becomes
ready, and nothing falls back. The container keeps every other control: uid
and gid 65532, no service-account token, a read-only root filesystem, and
every capability dropped. The helper still refuses root, a token mount, and
ambient credentials at startup. An unleased sandbox has no lease to bind a
guest to, so it runs its image unchanged.

### Each lease's bundle is one Secret, written before the sandbox

When `createSandbox` provisions a new lease, the service:
1. attaches the workspace volume, if there is one (ADR-057);
2. issues the lease's guest credentials and writes the bundle to the Secret
   `tahiti-guest-<hash of the lease>` in the sandbox namespace;
3. creates the sandbox, which mounts exactly that Secret read-only at
   `/run/tahiti/guest`, with mode 0400.

The rules:
- **No bundle, no sandbox.** If the Secret cannot be written, nothing is
  created. The create's claim is released, as for a volume refusal, so the
  next reconciliation frees the sandbox ID.
- **A pending replay delivers nothing new.** A replay of a create that is
  still pending reuses the credentials this process already delivered. After
  a restart, the replay delivers fresh ones.
- **Rotation.** Renewal issues fresh credentials and rewrites the Secret.
  The helper rereads its bundle every 30 seconds and accepts one only for
  its own binding. A failed rotation keeps the current credentials, which
  stay valid until their own expiry.
- **Withdrawal.** Once reconciliation has reaped an ended lease's sandbox,
  the same cleanup step deletes its Secret, before it releases the workspace
  volume. A failed delete fails the step, which the manager retries from
  durable state.
- **Write-only access.** The service account can create, patch, and delete
  Secrets in the sandbox namespace, and nothing else. It can never read,
  list, or watch one back, so a compromised service cannot harvest bundles.
  The service patches only the bundle's data key.
- **Exactly one Secret per pod.** A sandbox's volumes must be exactly
  `workspace`, `tmp`, and the bundle Secret its own lease label names, at
  mode 0400. Its command, port, and mounts must be exactly the guest's. Any
  change means the sandbox is never reported or reached.

The helper accepts a bundle file only if no one but it can read it and no
one but its owner can write it. That is either its own owner-only file, as
before, or a read-only file owned by root and group-owned by the helper's
own group, which is how the kubelet writes the Secret. Set-ID, sticky, and
execute bits are refused. Every process in the pod runs as the guest's
user, so commands can read the bundle. ADR-019 already accepts this: the
credentials authenticate only that lease, for at most 15 minutes.

### The manager reaches the guest at its pod address, through two layers

- **Address.** Once the sandbox is ready, the service reads the first pod
  IP the Sandbox reports and dials port 7443. It does this only after it
  has rechecked the Sandbox's ownership, lease, hardening, and readiness,
  and verified both network policies. Until then the lease's exec and file
  operations refuse as `guest unavailable`. The TLS binding still decides
  who is reached: an address that points elsewhere fails the handshake.
- **NetworkPolicy.** The driver creates or verifies a second policy,
  `tahiti-guest-ingress`. It admits only pods labelled
  `app.kubernetes.io/name: tahiti` in the service namespace (by default
  `tahiti-system`) to TCP 7443 of Tahiti's pods. The deny-all isolation
  policy is unchanged. An existing guest-ingress policy is verified, never
  repaired: any broadened source, other port, extra rule, or egress rule
  stops every create and every guest lookup.
- **Node baseline.** `render-sandbox-deny.sh --manager <cidr>` admits TCP
  from each given range to exactly port 7443 of a sandbox pod, plus the
  established replies. A sandbox pod is never admitted as a manager, even
  inside a manager range. New connections match only after the
  pod-interface drops, so a pod that forges a manager source address is
  dropped first, and `--manager` therefore requires `--pod-interface`. A
  sandbox pod still cannot open a connection.
  Operators pass exactly the pod ranges of the system nodes the service runs
  on. The baseline label stays `v1`: like `--proxy`, the exception is a
  parameter of the same verified ruleset.

The install verifier allows exactly these two policies, and in the sandbox
namespace only guest bundle Secrets and pods mounting no other Secret. It
proves by impersonation that the account can write Secrets but cannot read
them.

## Evidence

A live run on AKS with Kata
(`runtime/evidence/azure-2026-11-22-guest-conformance.json`) installed the
service with `install-service.sh`, Kata through its pinned chart, and the
node baseline with `--pod-interface 'cali*' --manager` the system node's pod
range. The install verifier passed with only its `runc` check skipped
(#174). In a sandbox of `deploy/images/guest-conformance`,
`crates/tahiti-client/tests/live_guest.rs` proved through the deployed
service:
- the guest answered 0.2 s after its sandbox was ready, under its own
  kernel (`6.18.56` on host `6.8.0-1073-azure`), as uid 65532, with the
  bundle mounted `0:65532` mode 440;
- files were created, written, read back, and listed; shell metacharacters
  stayed literal; a timed-out tree, a detached process included, was
  killed; a fork storm stayed within the exec budget; links out of
  `/workspace` were refused;
- all 16 in-guest egress attempts were denied: public IPv4 and IPv6, cloud
  metadata, DNS, ICMP, the API server, and the service pod;
- the guest had no token mount and no control-plane or cloud variable;
- a pod on the service's node reached the service but not the guest port;
- a renewal rewrote the bundle and the guest still served 120 s later, and
  the bundle was gone once the sandbox was reaped.

`live_service.rs`, the Go client's live test, and `live_workspace.rs` passed
on the same cluster with every data-plane operation reaching the guest. The
workspace probe ran through the guest's exec, and a replacement sandbox on
the other node found the same tree in `/workspace`.

## Consequences

- With the Kubernetes driver as its guest delivery, the deployed service's
  exec and file operations reach a real helper, proven live in Kata (see
  Evidence).
- A workload image must contain the helper. Images built for Tahiti start
  `FROM` the guest image. Arbitrary public images do not run as leased
  sandboxes.
- Kubelet secret updates can take a minute or more to reach the pod. A
  lease should therefore be renewed well before it expires, for example at
  half its duration, so the guest holds the rotated bundle before the old
  one expires. After a service restart, the new authority's credentials
  work only once the rewritten Secret reaches the pod.
- The service account can now write Secrets in the sandbox namespace. It
  could write a Secret that a hand-made pod mounts, but it cannot create
  pods, and a Sandbox may mount only one bundle Secret, by ADR-060's
  admission policy.
- The guest forwarder, the proxy in the service, and grant registration
  are ADR-059. The bundle Secret also carries the interception authority's
  certificate, empty without egress. Egress passed live in Kata in #177.
