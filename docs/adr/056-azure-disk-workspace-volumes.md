# ADR-056: Customer-managed-key workspace volumes on Azure Disk CSI

- Status: Accepted
- Date: 2026-11-21
- Amended: 2026-11-21 (sandboxes mount the claim, ADR-057, issue #169)
- Amended: 2026-11-24 (retirement, recovery, and verified destruction,
  issue #189)

## Context

ADR-028 defines the workspace volume boundary, `WorkspaceVolumeBackend`,
and requires production backends to:
- encrypt at rest with an external key;
- keep the record's integrity-protected metadata;
- attach exclusively to one compute;
- compute a detached-disk checksum without returning file bytes (ADR-030).

Only `MemoryWorkspaceVolumeBackend` existed (release blocker B2, issues #143
and #160).

`KeyVaultKeyProvider` (ADR-050) resolves each workspace to a reference for
a versioned Key Vault key. On AKS, an Azure managed disk is encrypted with a
customer-managed key through a Disk Encryption Set, which a storage class of
the Azure Disk CSI driver names.

## Decision

### A claim per workspace volume, on its key's storage class

`AzureDiskVolumeBackend` keeps each volume as one persistent volume claim:
- The claim is in the catalog's namespace, named `tahiti-ws-<32 hex>` from
  the opaque volume ID.
- It is requested on the storage class mapped to the volume's key.
- Its access mode is `ReadWriteOncePod`, so the cluster lets exactly one pod
  mount it.
- The claim is the system of record. There is no other store.

### The disk catalog maps keys to Disk Encryption Sets

`DiskCatalog::from_json` reads one closed document:

```json
{
  "version": 1,
  "namespace": "tahiti-workspaces",
  "disk_size_gib": 32,
  "classes": [
    {
      "key_id": "https://<vault>.vault.azure.net/keys/<name>/<version>",
      "storage_class": "tahiti-ws-<name>",
      "disk_encryption_set": "/subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Compute/diskEncryptionSets/<name>"
    }
  ]
}
```

- **The key ID.** Each entry's `key_id` is the versioned key its Disk
  Encryption Set holds. Its key reference is derived exactly as
  `KeyVaultKeyProvider` derives it, so the provider's answer selects the
  class.
- **One to one.** A key, a storage class, and a Disk Encryption Set each
  appear once.
- **Bounds.** Up to `MAX_DISK_CLASSES` (256) classes, each needing its own
  Disk Encryption Set within the region's quota, and a disk of 1 to 4,096
  GiB. Unknown fields fail.
- **Tahiti creates none of them.** The operator creates the Disk Encryption
  Sets and the storage classes. Tahiti only verifies them.

### The record is HMAC-protected and checked against the live disk

The claim's annotations hold the record:
- the volume ID;
- the owner binding;
- the key reference;
- the encryption assertion;
- the abandoned marker;
- an HMAC-SHA256 over all of these and the storage class, keyed by a
  `RecordKey` of 32 to 64 bytes that only the control plane holds.

Every read rebuilds the record and checks it against the cluster:
- the MAC must verify;
- the claim must be single-pod and on its key's storage class;
- that storage class must:
  - use `disk.csi.azure.com`;
  - name the key's Disk Encryption Set;
  - reclaim with `Retain`;
- once the claim is bound, its volume must:
  - use the same driver and class;
  - carry the Disk Encryption Set in its CSI attributes;
  - be bound to exactly this claim;
  - reclaim with `Retain`.

Failures are reported in three ways:
- **Unencrypted.** Anything that cannot be verified returns the record as
  unencrypted, so the manager refuses it as an integrity failure (ADR-028)
  without reading the disk.
- **Abandoned.** A claim being deleted, a claim whose volume is gone, or a
  claim marked `Lost` is abandoned.
- **Conflict.** A claim without Tahiti's annotations for this volume ID is a
  conflict. It is never adopted.

A claim is created only after its storage class has passed the same check,
so an unencrypted disk is never requested.

### Attach is an exclusive, versioned holder on the claim

- **Holder.** `attach` records the compute ID on the claim with its own MAC,
  replacing the claim only at the resource version it read. A lost race
  re-reads, at most three times, then fails as a conflict, never as a blind
  write.
- **Defence in depth.** Before attaching, the backend re-verifies the
  record, whatever the manager already checked.
- **A forged holder counts.** A holder without a valid MAC blocks attach,
  detach, and checksum alike.
- **Detach.** `detach` clears only the matching holder.
- **Mounting.** The claim's single-pod access mode enforces exclusivity on
  the node as well. Mounting the claim into the sandbox pod is the
  Kubernetes driver's step, separate from this backend.

### The detached checksum is a read-only job that reports only a digest

`snapshot_checksum` runs a job, with the claim detached, that mounts the
claim read-only.

The pod runs as follows:
- no service account token and no service links;
- a read-only root filesystem;
- every capability dropped except `DAC_OVERRIDE` (`DAC_READ_SEARCH` until
  ADR-060), so root can read every file. Its claim and root filesystem are
  mounted read-only, so it can change nothing;
- `backoffLimit: 0` and a deadline;
- the BusyBox image pinned by its index digest
  (`DEFAULT_READER_IMAGE`, overridable only with another digest-pinned
  image).

`READER_SCRIPT` hashes one line per entry, sorted by path bytes:
- the path in hex;
- the type;
- the octal permissions, owner, and group;
- for a file, its size and content SHA-256;
- for a link, its target in hex.

Only the SHA-256 of those lines is written to the termination message.

The rules:
- **Fails closed.** A path containing a newline, or an unreadable entry,
  fails the run. The digest is never ambiguous or partial.
- **Only a digest.** The backend accepts only a clean exit with exactly 64
  lowercase hex characters.
- **The job never outlives its call.** It is deleted after every reading.
- **A mounted disk is never read live.** A disk that another pod still
  mounts cannot start the job, so the reading times out.

### A restore attaches only the disk it read

`attach_snapshot` works in three steps:
1. read the checksum;
2. compare it with the manifest's;
3. attach, only if the claim still has no holder and its attach count is
   unchanged since the reading.

The count catches a disk attached, written, and detached while it was being
read. The attach itself is versioned like any other.

### Retirement, recovery, and verified destruction

Operators retire, recover, and confirm the destruction of a volume with
the commands of ADR-047 (#189). The service still never deletes a claim,
a disk, or a key (ADR-050, ADR-057). Destruction is crypto-shredding: the
operator deletes the key with their own credentials, and the service
reports it destroyed only when Key Vault is certain it is purged.

- **Every command is bound to one claim.** It names the tenant, workspace,
  and the claim's `metadata.uid`. The volume ID comes from the tenant and
  workspace, so no command can name another workspace's claim. A claim
  with another UID, such as one deleted and created again, is
  `unconfirmed`. The claim's record must verify against the workspace and
  the key its binding names.
- **Retiring signs the marker.** It sets the record's abandoned flag and
  signs it again with the record key, in one optimistically concurrent
  write that rechecks the UID and refuses a claim with a holder. A retired
  claim never attaches, its data and key are untouched, and retiring it
  again changes nothing. A lost or deleting claim can still be retired, so
  that its key's destruction can be confirmed: a claim whose disk is gone
  has nothing left to encrypt. A marker set by hand fails the record's MAC,
  and an unverified record is never signed again.
- **Retiring names the key.** The reply names the key in Key Vault and says
  whether it is exclusive: no other workspace's volume names that key, at
  any version. Deleting a key deletes every version, and every disk it
  encrypts.
- **Recovery needs an intact disk and a usable key.** It clears the marker
  only for a claim that is not deleting or lost, and only while its key
  still verifies in Key Vault (ADR-050).
- **Destruction is reported with certainty.** For a retired claim, the
  service reports the bound key's state: present, soft-deleted, or purged,
  from the existing `key_destruction` check. Only purged means the disk is
  unrecoverable. With purge protection, a deleted key is purged when its
  retention ends, so a key reaches purged days after its deletion.
- **No new permission.** Retiring and recovering update the claim, which
  the service already may. `Key Vault Reader` already reads deleted keys.

### Errors

The Kubernetes answers map to backend errors:

| Answer | Backend error |
| --- | --- |
| `404` | Not found |
| `409` | Conflict |
| Anything else: a refusal, an outage, a malformed answer, or no answer within `DISK_API_TIMEOUT` (10 s) | Unavailable |

`Debug` output names the namespace and the counts. It never names a key
reference, a Disk Encryption Set, or the record key.

## Evidence

`crates/tahiti-azure-disk/tests/azure_disk_backend.rs` runs the backend
through `WorkspaceVolumeManager` and `SnapshotManifestManager` against an
in-process Kubernetes API. It mirrors the memory backend's contract tests
(ADR-028, ADR-030), and covers:
- a checksum surviving compute replacement and restart;
- cross-workspace denial;
- twelve ways to tamper with or lose the record or its encryption, each an
  integrity failure that never reads the disk;
- foreign claims and forged holders;
- lost disks reported as abandoned, and detach only by the holder;
- audit, key, API, and cancellation uncertainty;
- lost races and concurrent backends;
- restores, including disks that changed, could not be read, were still
  mounted, or were attached while read;
- claims refused on an unencrypting or missing storage class;
- configuration bounds and redaction.

Mutation testing removed each check in turn. All 22 mutants fail the tests.

`crates/tahiti-azure-disk/tests/reader_script.rs` runs `READER_SCRIPT` in
the pinned image, as root with only `DAC_OVERRIDE` (ADR-060), read-only,
without network:
- it matches the fake cluster's reference encoding over files, directories,
  links, a FIFO, setuid and private files, and non-ASCII and whitespace
  names;
- it refuses a newline in a path.

`FAULT-STORAGE-002` (`crates/tahiti-recovery/src/azure_disk.rs`) runs the
backend while the claim API fails, a claim write is refused, the storage
class cannot be read, the API stalls, or the reader cannot read the disk:
- nothing attaches during the outage;
- another tenant attaches nothing, during the outage or after it;
- the owner's disk restores with its checksum intact after recovery.

A live run on AKS (`runtime/evidence/azure-2026-11-21-disk-volumes.json`)
ran `tests/live_aks.rs` inside the cluster, as the control plane runs. The
setup was:
- a pod whose service account is federated through AKS workload identity;
- exactly the RBAC above;
- a temporary Key Vault, RSA key, and Disk Encryption Set.

The run showed:
- **Identity.** The key reference resolved through workload identity and
  Key Vault.
- **Encryption.** The Azure disk was encrypted with the customer-managed
  key through the Disk Encryption Set, and its bound volume carried
  `diskEncryptionSetID`.
- **Checksum.** The detached checksum job on the real ext4 disk reported
  exactly the digest of the files written.
- **Restore and tampering.** The disk restored onto replacement compute,
  and a relabelled claim failed as `Integrity`.
- **Exclusivity.** A second pod on the claim stayed unscheduled, refused by
  `ReadWriteOncePod`.

Azure reports the Disk Encryption Set's resource group in upper case, so
resource IDs are compared case-insensitively. This was also the first live
run of `WorkloadIdentity`.

Reproduce with:

```sh
./tests/azure_disk_backend_contract.sh
cargo test -p tahiti-azure-disk --all-features
cargo test -p tahiti-azure-disk --all-features --test reader_script -- --ignored
# In a pod on AKS, with the variables tests/live_aks.rs documents:
live_aks --ignored --nocapture
```

## Consequences

- **Sandboxes mount the claim.** ADR-057 attaches each workspace's claim to
  its sandbox's lease and mounts it at `/workspace`.
- **The control plane needs Kubernetes access.** In the catalog's namespace
  it needs `get`, `create`, and `update` on persistent volume claims,
  `create` and `delete` on jobs, and `list` on pods. Cluster-wide, it needs
  `get` on storage classes and persistent volumes. It needs no Azure
  permission.
- **The record key is a deployment secret.** Rotating it makes existing
  records unverifiable, so they fail closed until re-recorded.
- **Restores read the disk twice.** Each checksum attaches the disk to a
  node, so a restore takes about two disk attaches longer than an attach.
- **The service never deletes a volume.** Detach keeps the disk. An
  operator retires a volume, deletes its key, and deletes the claim, the
  volume, and the managed disk with their own credentials once the service
  confirms the key purged (`docs/recovery.md`). The service cannot confirm
  the managed disk's deletion: it holds no Azure permission, and the disk
  is unreadable once its key is purged.
