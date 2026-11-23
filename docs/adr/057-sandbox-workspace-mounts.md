# ADR-057: Sandboxes mount their workspace's persistent volume

- Status: Accepted
- Date: 2026-11-21

## Context

`AzureDiskVolumeBackend` (ADR-056) keeps one encrypted, persistent volume
per workspace, as a claim that admits a single pod. The Kubernetes driver
still mounted an `emptyDir` at `/workspace`, so a sandbox's files were lost
with its compute, and pause, resume, and restore (ADR-029, ADR-030) never
reached a real sandbox (issue #169, part of release blocker B2).

Three facts shape the design:
- **One sandbox per workspace.** A workspace has one volume, and its claim
  admits one pod, so only one sandbox in a workspace can hold it at a time.
- **Pods mount only their own namespace's claims.** The workspace claims
  must live in the sandbox namespace.
- **Reconciliation acts on ended leases.** It reaps a sandbox by its
  lease and owner, with no caller credential, but releasing a volume must
  still be audited.

## Decision

### The volume is attached to the lease before the sandbox exists

When `createSandbox` provisions a new lease, the service:
1. claims the workspace's volume and attaches it to the lease's ID, through
   `WorkspaceVolumeManager`, with the caller's verified authorization;
2. creates the sandbox with exactly that claim mounted at `/workspace`
   (`create_leased_with_workspace`).

The rules:
- **Concurrency.** If another lease holds the volume, the create fails as
  `lease_conflict`. No Sandbox resource is created, and the claim the
  create made is released, so the next reconciliation frees the sandbox ID
  for a retry with a new key.
- **Uncertainty.** If identity, the key, audit, the volume API, or the
  claim's integrity is uncertain, the create fails as `internal`, with
  nothing created.
- **Trusted claim names only.** The claim's name comes from the trusted
  volume target, through the backend (`workspace_claim`). It never comes
  from a workload or a request. `WorkspaceMount` accepts only a DNS label.
- **No silent fallback.** A driver that cannot mount a workspace refuses
  `create_leased_with_workspace` by default, so a sandbox never silently
  runs on an ephemeral workspace. `AdmittedSandboxDriver` admits the image,
  then forwards the mount.

### The driver mounts exactly that claim, and nothing else

A mounted sandbox has:
- a `workspace` volume from the claim, recorded in its
  `tahiti.dev/workspace-claim` label;
- `fsGroupChangePolicy: OnRootMismatch`, so the kubelet re-owns the disk
  only when its root does not already match. A later mount then never
  changes the detached checksum (ADR-030).

A sandbox's volumes must be exactly `workspace` and an ephemeral `tmp`. The
workspace is either ephemeral or exactly the labelled claim, writable. Any
other volume (a secret, a projected token, a second claim), a swapped
claim, or a label without its claim makes the sandbox unhardened. It is
then never reported, as any weakened sandbox is (ADR-047).

A retried create must find the same claim, or none if it asked for none.

### The volume is released only after its sandbox is reaped

`WorkspaceVolumeManager::release(tenant, workspace, compute)` is the
control plane's release:
- It needs no caller credential. It never reads or exposes the volume.
- It is audited as `detach_authorized` before the detach.
- It changes nothing when the volume does not exist, has no holder, or is
  held by another compute. A retry is therefore safe.
- A backend reports the holder through the new `holder` method. A holder
  that cannot be verified is an error, so nothing is released on a guess.

The service runs the release inside the manager's cleanup step:
- **When it runs.** After the driver reaps the sandbox by UID, or when the
  sandbox is already absent.
- **When it fails.** The cleanup step fails, and the manager retries it from
  its durable state.
- **What that guarantees.** A release lost to an outage or a restart is
  retried, and a volume is never released while its sandbox may still
  exist.
- **Exclusivity on the node.** A pod that is still terminating keeps the
  claim, because it admits only one pod, so the next sandbox or checksum
  job waits for it.

A lease can end while its create is still in flight. Reconciliation may then
find no sandbox yet and release the volume before the create lands. So when
the lease has ended by the time the create returns, the service reaps the
sandbox it just created and releases again, through the same cleanup path.
No sandbox outlives its lease or keeps running on a volume it no longer
holds.

### Production requires persistent volumes

The service configuration gains a `workspace_volumes` section, naming:
- the disk catalog and the key catalog;
- the record key;
- the roots trusted for Key Vault and Entra;
- the volume audit stream.

The rules:
- **Production requires it.** The production runtime profile does not start
  without the section.
- **The namespace must match.** The disk catalog's namespace must be the
  sandbox namespace.
- **Startup takes the volumes exactly when they are configured.** The
  volume audit stream is proven writable with the others.
- **Keys come through workload identity.** The service resolves keys
  through AKS workload identity and `KeyVaultKeyProvider`.

The service's Kubernetes access grows by exactly what ADR-056 needs, and
the deployment contract checks the rule set for equality. It still has no
pod creation, exec, secrets, watch, or patch, and it can never delete a
claim.

## Evidence

- **Driver (`crates/tahiti-driver-k8s/src/tests.rs`):**
  - the mount, its label, and the ownership policy;
  - a retry with another claim, or none, conflicts;
  - an injected secret or projected volume, a swapped or read-only claim, a
    missing workspace, or a labelled ephemeral workspace is never reported;
  - mount names are DNS labels.
- **Driver default (`crates/tahiti-driver/src/leased.rs`):** a driver
  without workspace support refuses a mount.
- **Workspace volumes (`crates/tahiti-workspace/tests/workspace_volumes.rs`):**
  - release frees only the named compute;
  - it is audited first and a no-op when retried;
  - it keeps the hold through backend, audit, and cancellation
    uncertainty;
  - the file audit sink writes owner-only JSON lines.
- **Azure Disk backend (`crates/tahiti-azure-disk/tests/azure_disk_backend.rs`):**
  - the holder is read from the claim;
  - a forged holder is refused.
- **Service (`crates/tahiti/tests/workspace_mounts.rs`), over mutual TLS:**
  - a sandbox mounts its workspace's claim, held by its lease;
  - a second sandbox in one workspace is a `lease_conflict` that creates
    nothing;
  - the volume is released only after reaping;
  - a lease that ends while its create is in flight leaves no sandbox and
    no held volume;
  - a failed release is retried until it lands;
  - volume and volume audit outages start nothing;
  - without volumes, the workspace stays ephemeral.
- **Startup (`crates/tahiti/tests/startup.rs`):**
  - volumes are given exactly when configured;
  - the section is closed and complete;
  - its audit stream must be writable.
- **Mutation testing:** each check was removed in turn, and all 13 mutants
  fail the tests.

A live run on AKS (`runtime/evidence/azure-2026-11-21-workspace-mounts.json`)
installed the service with `install-service.sh`, Kata through its pinned
chart, and the network baseline on two amd64 sandbox nodes. Through the Rust
client (`crates/tahiti-client/tests/live_workspace.rs`):
- a Kata sandbox (guest kernel `6.18.56` on host `6.8.0-1073-azure`) found
  the probe tree on its encrypted workspace disk;
- a second sandbox in the workspace was refused as `lease_conflict`;
- after release and reconciliation, a replacement on the other node found
  the same tree with the same digest. An earlier sandbox of the previous
  service image had written it, so the workspace also survived a rollout.

The live run found that a refused create kept its lease, holding the
sandbox ID until the lease expired. The claim is now released.

`FAULT-STORAGE-003` (`crates/tahiti-recovery/src/workspace_mount.rs`) runs
the real service, over the real Kubernetes driver and the real
`AzureDiskVolumeBackend`, while the claim API fails, refuses writes, or
stalls. During the outage:
- no sandbox starts in the faulted workspace;
- a released sandbox is reaped but its volume stays held;
- the failed cleanup is kept for a retry.

After recovery:
- the retry releases the volume;
- the next sandbox mounts the same claim;
- another tenant never sees the faulted lease.

## Consequences

- **One sandbox per workspace at a time.** Clients that ran several
  sandboxes in one workspace get `lease_conflict` for all but one, and can
  retry once it is released and reconciled.
- **Release waits for reconciliation.** After `releaseSandbox`, a
  workspace's next sandbox can start once a reconciliation pass has reaped
  the old one (`reconcile.interval_ms`).
- **Deployment.** A deployment creates, in `tahiti-system`:
  - the `tahiti-volumes` ConfigMap (disk catalog, key catalog, roots);
  - the `tahiti-volume-key` Secret (record key);
  - the workload identity federation for the `tahiti` service account,
    whose client ID `install-service.sh` takes.
- **Pod security.** The sandbox namespace enforces `baseline`, which admits
  the checksum job's `DAC_OVERRIDE` (ADR-060).
- **Residual risk, closed by ADR-060: no admission policy.** The service account can create
  Sandboxes, and now the checksum Jobs, in the sandbox namespace. Neither is
  restricted at admission to Tahiti's hardened templates: the driver and
  the backend render them, and the driver re-verifies Sandboxes on every
  read. A compromised control plane could already run pods there through
  Sandboxes, so Jobs add no new power. An admission policy admitting only
  the hardened sandbox template and the exact reader Job, with Pod Security
  on the namespace, is ADR-060.
- **The guest's view is validated live.** The guest helper runs in each
  leased sandbox (ADR-058). On AKS with Kata, the workspace probe ran
  through the helper's exec, and a replacement sandbox on another node found
  the same tree in `/workspace`
  (`runtime/evidence/azure-2026-11-22-guest-conformance.json`).
- **AKS ships a `runc` RuntimeClass.** Its addon manager reconciles it, so
  the production install check's "no `runc` class" rule cannot hold on AKS.
  The driver always pins `kata-qemu`, and the admission policy refuses a
  `runc` sandbox, which the install check now requires instead (ADR-060).
