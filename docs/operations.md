# Operations runbook

This runbook covers routine change and incidents on a cluster built with
[`install.md`](install.md). For each injected fault,
[`recovery.md`](recovery.md) gives the documented end state, the recovery
point (RPO), and the recovery time (RTO). The same principle applies
throughout: when identity, policy, network, credential, or audit state is
uncertain, Tahiti denies. Recovery restores that state; it never bypasses
the check.

## Upgrades

Change one component at a time, through a reviewed change to its pin:

| Component | Pin | Change |
| --- | --- | --- |
| containerd, Kubernetes, CNI | `deploy/cluster/prepare-node.sh`, `deploy/cluster/kubeadm.yaml` | Versions |
| Pod network, Metrics Server, Kata | `deploy/cluster/install-addons.sh` | Manifest and chart SHA-256s, image digests |
| Agent Sandbox | `scripts/install-agent-sandbox.sh`, `runtime/components.json` | Manifest SHA-256, controller digest |
| Node baseline | `deploy/node/` | The ruleset and its verifier |
| Control-plane service | `deploy/images/tahiti/Containerfile`, `deploy/service/` | Image digest, through `install-service.sh` |

Then roll it out one sandbox node at a time:

1. **Take the node out of service:**

   ```sh
   kubectl label node <sandbox-node> tahiti.dev/network-baseline-
   kubectl cordon <sandbox-node>
   ```

   Removing the label stops new sandboxes from being scheduled there.
   Running sandboxes finish, or their leases expire and reconciliation reaps
   them (`FAULT-NODE-001`).
2. **Drain the node** once it runs no sandbox:

   ```sh
   kubectl drain <sandbox-node> --ignore-daemonsets
   ```

3. **Apply the reviewed change:** re-run the pinned script, or apply the
   reviewed upgrade for the component.
4. **Re-attest the node:** reload and verify the baseline, then return it to
   service:

   ```sh
   kubectl uncordon <sandbox-node>
   kubectl label node <sandbox-node> tahiti.dev/network-baseline=v1
   ```

5. **Re-run the verification set** in [`install.md`](install.md#verify-the-installation):
   - `scripts/verify-default-install.sh`;
   - `scripts/qualify-kata-profile.sh`;
   - the threat, red-team, and recovery suites.

   A Kata or Kubernetes change also needs a new capacity run
   (`scripts/benchmark-capacity.sh`) when pod overhead or requests change. The
   node's capacity is `floor((allocatable CPU − system requests) ÷ (100m + Kata overhead))`
   ([`capacity-performance.md`](capacity-performance.md)).

The service runs one replica with the `Recreate` strategy, so an upgrade
stops the old process before the new one starts (R1). Requests fail during
the restart. Lease state survives on its volume, and after the restart each
ready sandbox's guest credentials return with its next renewal
([`recovery.md`](recovery.md)).

### One manager

Lease state has exactly one manager, with no standby
([ADR-062](adr/062-fenced-single-manager-state.md)). The service enforces
this, and refuses to start rather than share or roll back its state:

| Startup error | Meaning | Do |
| --- | --- | --- |
| `lease state is held by another manager` | Another process holds the state file's lock. | Find and stop it. Never run a second replica, or the binary by hand against the state path. |
| `lease state is older than its rollback anchor` | The state file is older than the last commit, or missing: a restore, or another node's copy. | Follow [Recovering from a refused lease state](recovery.md#recovering-from-a-refused-lease-state). |
| `the lease state's rollback anchor is unavailable` | Production has no `state.anchor`, or its identity, roots, or container are unusable. | Fix the configuration or the role assignment. |

Operating constraints:

- **One replica.** Keep `replicas: 1` and `strategy: Recreate`. Never scale
  the deployment up.
- **Local storage.** Keep the state on a local file system. The lock is
  `flock`, which network file systems may not enforce.
- **The anchor stays outside the state's volume.** Never restore the anchor
  blob along with the state, and never point two deployments at one anchor.
  Grant `Storage Blob Data Contributor` on the anchor's container to the
  service's workload identity only. Anyone who can delete the blob can
  disable rollback detection once.
- **Azure Storage is on every change.** While it is unavailable, every lease
  change is refused with `internal`, and reads still answer. Nothing in
  memory changes, so the retry after recovery commits normally.
- **No failover.** Losing the state's node stops the service until the
  node, or its volume, returns. A backup is older than the anchor, so
  restoring one is an incident step ([`recovery.md`](recovery.md)).

### Releasing Tahiti's images

The service and guest images are released with `scripts/release-images.sh`
(ADR-061), from a clean checkout of the commit to release, by an operator who
holds the release key:

```sh
TAHITI_RELEASE_SIGNING_KEY_FILE=<seed file> \
TAHITI_REGISTRY_USERNAME=<user> TAHITI_REGISTRY_PASSWORD=<token> \
  ./scripts/release-images.sh release <registry> <policy revision> <out dir>
```

For Azure Container Registry, `az acr login --name <registry> --expose-token`
gives the user and token, and `docker login` with them lets the build push.
The script:

1. builds each image twice from scratch and stops unless both builds have
   the same digest;
2. pushes it by digest, tagged with the commit;
3. scans it with Trivy, then signs SLSA provenance, the CycloneDX SBOM, and
   the scan with the release key;
4. attaches the three envelopes as DSSE referrers, reads them back from the
   registry, and admits the image under the release trust policy.

A critical finding stops the release unless it is waived. The guest image's
Debian base carries CVE-2023-45853 in `zlib1g`, which Debian will not fix, so
each release waives it for the guest digest only, with an expiry at most 90
days away:

```sh
TAHITI_RELEASE_SIGNING_KEY_FILE=<seed file> \
  ./scripts/release-images.sh release <registry> <policy revision> <out dir> \
  --waive tahiti-guest:CVE-2023-45853@<YYYY-MM-DD>
```

Waive only a finding you have reviewed: the script prints the critical
findings it refuses, and keeps each image's Trivy report in `<out dir>`. `<out dir>/release.json` records each image digest, and
`<out dir>/trust-policy.json` is the release trust policy for that registry.
Deploy the service by that digest with `install-service.sh`, and build
workload images `FROM` the guest digest.

A release image keeps starting only while its scan is at most 30 days old.
Before then, re-attest it at the commit it was built from, with a higher
policy revision and the same waivers:

```sh
TAHITI_RELEASE_SIGNING_KEY_FILE=<seed file> \
  ./scripts/release-images.sh attest <registry>/tahiti-guest@sha256:<digest> <commit> <policy revision> <out dir> \
  --waive tahiti-guest:CVE-2023-45853@<YYYY-MM-DD>
```

To revoke a release image, publish a higher revision of the trust policy
with its digest in `revoked_digests`. To revoke the key, list
`tahiti-release` in `revoked_key_ids`, generate a new key with
`tahiti-provenance generate-key`, commit its public half to
`security/release/release-signing-key.json`, and re-release.

### File operation audit and protocol 1.8

Before upgrading to a service that audits file operations (#77):

1. Create Secret `tahiti-reference-key` with `reference.key`, the
   deployment's reference key ([`install.md`](install.md)).
2. Add `audit.files` and `audit.reference_key` to the configuration
   ([`configuration.md`](configuration.md#service)).

Without them the new service refuses to start, and the old one keeps
serving.

Each file write and directory creation then appends to `audit.files`. The
records carry no path, only `path_ref`, a keyed reference scoped by the
caller's workspace. To check whether a record concerns a path you suspect,
recompute the reference with the deployment key, using the same tenant and
workspace, through `Pseudonymizer::reference(ReferenceKind::Path, <workspace
binding>, <path>)`. The workspace binding is
`ArtifactScope::new(tenant, workspace)?.workspace_binding()`. Rotating the
key breaks this correlation for older records, as it does for telemetry
(ADR-043).

A write whose outcome is `unconfirmed` (HTTP 500 `unconfirmed` from protocol
1.8) may be visible but is not confirmed durable. Treat it as failed, and
converge by reading the file or writing it again with `overwrite`.

### Manager state version 3

Manager state version 3 adds a commit `generation`, which the rollback
anchor binds (#146). The first start of a version-3 service on a version-2
file migrates it in place: the records are unchanged, the generation starts
at 0, and the file is saved as version 3 before the service serves. A
version-1 file takes both migrations at once.

Enable the anchor with the upgrade:

1. Create a container for the anchor, in a storage account that is not the
   state volume's backup target, or reuse the broker's state container
   with its own blob name (ADR-048).
2. Assign `Storage Blob Data Contributor` on that container to the
   service's workload identity.
3. Add `state.anchor` to the configuration
   ([`configuration.md`](configuration.md#service)).

On its first start with the anchor, the service adopts the current state
file and writes the anchor. Back up the state file first, as for any
change window.

### Manager state version 2

Manager state version 2 keys each sandbox record by its owning tenant,
workspace, and sandbox ID, so one workspace's sandbox IDs never conflict with,
or reveal, another's (#150). The first start of a version-2 service on a
version-1 state file migrates it in place:

- Each record is re-keyed by the owner it already records. Version 1 held
  each sandbox ID once, so no two records can merge.
- Leases, cleanup progress, pause state, and idempotency records carry over
  unchanged. Held leases stay valid, and a sandbox awaiting its reap stays
  reserved, now only within its own workspace.
- The migrated file is validated as version 2 and saved before the service
  serves any request.
- A version-1 file that is inconsistent, such as a record filed under
  another ID than its own, is refused and left untouched. The service then
  fails to start, as for any malformed state.

Back up the state file before the upgrade, as for any change window.

Tahiti libraries follow the protocol's compatibility rules
([`api-contracts.md`](api-contracts.md)): a minor version is additive, and a
major version needs a coordinated client and server change.

## Rollback

Roll back by redeploying the previous reviewed pin, using the same
node-by-node procedure:

- **Packages:** reinstall the previous pinned versions on the cordoned node.
- **Kata:** `helm rollback kata-deploy <revision> -n kata-system`, or
  re-run the previous `install-addons.sh`, then re-run qualification.
- **Agent Sandbox:** re-apply the previous pinned manifest through the
  previous `install-agent-sandbox.sh`.

Some state must never roll back, because rolling it back re-grants something
that was withdrawn:

- **Trust policy and namespace bindings:** their revisions only increase.
  Load a new document at a higher revision instead.
- **Revocations:** restoring an older revocation store would un-revoke a
  connector or grant. Revocations are only ever added.
- **Approval grants:** an older approval store could let a consumed grant be
  replayed.

Manager state is a closed, versioned schema. An older binary refuses state
it cannot read, so it fails closed instead of misreading it. Downgrading
across a state schema change therefore needs a reviewed migration. No
migration from version 2 back to version 1 exists: once workspaces hold the
same sandbox ID, version 1 cannot represent them. A version-1 service
refuses a version-2 file and does not start. Likewise, a version-2 service refuses a
version-3 file. Downgrading below version 3 also gives up rollback
detection.

## Backup and restore

| State | Where | Back up | Restore |
| --- | --- | --- | --- |
| Lease and lifecycle state | `FileStateStore` file, at most 1 MiB, owner-only, anchored by one Azure blob (ADR-062) | A snapshot after each change window, plus continuous copies of the lifecycle audit. Never back up or restore the anchor with it. | Only the state as last committed opens. A snapshot is older than the anchor, and opens only after the reviewed steps in [`recovery.md`](recovery.md#recovering-from-a-refused-lease-state). Then reconciliation runs before serving: leases that expired are reaped, and a released ID stays reserved until it is reaped. |
| Lifecycle, broker, memory, and other audit | External append-only sinks | The audit store's own retention | Never edit it. A gap in audit is an incident. |
| Approval grants | Durable `ApprovalStateStore` | With the deployment's database | Never restore an older copy. If it is lost, revoke every outstanding grant and have approvers re-issue. |
| Revocations | Durable `RevocationStateStore` | With the deployment's database | Never restore an older copy. If it is lost, revoke every connector, then re-enable each one deliberately. |
| Trust policy, namespace bindings, egress rules, broker policy | Reviewed configuration documents | In version control | Re-apply at a higher revision |
| Workspace volumes | Encrypted backend, with keys in the key manager | Backend snapshots. Keys stay in the key manager and are never exported. | A restored volume attaches only for its own workspace and key (ADR-028), and only after its old compute is reaped (ADR-029) |
| Browser profiles | Encrypted per-workspace volume with a separate key | As for workspace volumes | As for workspace volumes. Cookies are never copied into the workspace. |

Snapshots are secret-free by design (ADR-030), and a restore re-authorizes
instead of reusing old credentials. [`recovery.md`](recovery.md) gives the
RPO for each kind of state.

## Operator commands

Operator commands finish states that Tahiti deliberately leaves fail-closed
(ADR-047, #145). They are served only when the configuration has an
`operators` section ([`configuration.md`](configuration.md#service)):

- **Identity:** each operator has its own SPIFFE certificate under the
  service's client CA, bound to the tenants it manages. Issue operator
  certificates separately from workload certificates, and keep them short
  lived.
- **Authorization:** a command for a tenant the operator does not manage is
  `403 forbidden`, and does nothing. A workload certificate cannot run one.
- **Audit:** every authorized command is recorded in the operator audit
  stream, naming the operator and the resource, before it acts. Without
  that record it does nothing. Keep the stream with the others for review.
- **Idempotence:** every command can be repeated. A repeat after success
  reports that nothing was left to do.

| Command | Use |
| --- | --- |
| `POST /v1/operator/sandboxes/clear-exhausted` | Clear a sandbox whose cleanup reported `retries_exhausted`, so its ID can be leased again. See [`recovery.md`](recovery.md#when-cleanup-is-exhausted). |
| `POST /v1/operator/volumes/retire` | Quarantine a detached workspace volume so it never mounts again, before destroying it, or an abandoned one. It names the key to destroy. |
| `POST /v1/operator/volumes/recover` | Return a retired volume to service while its disk and key are intact. |
| `POST /v1/operator/volumes/confirm-destroyed` | Report a retired volume's key as `present`, `soft_deleted`, or `purged`. Only `purged` means its data is unrecoverable. See [`recovery.md`](recovery.md#destroying-or-recovering-a-workspace-volume). |
| `POST /v1/operator/browser-profiles/delete` | Delete a workspace's browser profile that no browser session holds. It never launches again under its key. It names the key to destroy. |
| `POST /v1/operator/browser-profiles/confirm-destroyed` | Report a deleted profile's key as `present`, `soft_deleted`, or `purged`. See [`recovery.md`](recovery.md#deleting-a-browser-profile). |

## Incident response

Each action below is fail-closed. First, contain the incident without
destroying evidence. Then restore from trusted pins.

| Signal | Contain | Then |
| --- | --- | --- |
| Suspected guest escape or host breakout | Remove the node's baseline label and cordon it. Revoke every connector used by tenants on that node (`RevocationRegistry::revoke_connector`). Keep the node for forensics; do not delete it. | Rebuild the node from scratch with `install.md`, re-attest it, and re-run qualification. Rotate any credential the node could reach. |
| Leaked or misused credential | Revoke the connector or grant. Revocation is durable, and blocks the next action before token resolution (ADR-027). | Rotate the credential with the provider. Review the broker audit for actions taken under it. |
| Baseline check timer fails, or unexpected egress | Remove the node's baseline label. The driver stops scheduling there. | Reload and verify the baseline. Review egress rules for unscoped entries (`RT-NET-001`). |
| RuntimeClass handler changed or missing | Nothing more: the driver already refuses every create, and audits the refusal (`RT-RUNTIME-001`). | Restore the class with `install-addons.sh`. Investigate who changed cluster-scoped objects. |
| Audit store outage | Nothing more: protected actions and cleanup already deny (`FAULT-AUDIT-001`). | Restore the store. Reconciliation resumes within its retry budget. |
| Cross-tenant exposure suspected | Release the affected leases. Detach and quarantine the affected volumes. Keep the audit. | Re-run the red-team suite. Treat any finding as a release blocker. |
| Cleanup exhausted (`retries_exhausted`) | The sandbox ID stays reserved. | Restore the cluster API, then clear the record with the operator command in [`recovery.md`](recovery.md#when-cleanup-is-exhausted). |
