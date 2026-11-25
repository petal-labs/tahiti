# Failure and disaster recovery

This runbook lists, for every fault Tahiti is tested against:

- what fails closed;
- what recovers automatically;
- the state recovery must end in;
- what an operator does.

The `tahiti-recovery` suite injects each fault into the real components and
checks that end state, in CI. The decision record is
[ADR-046](adr/046-failure-and-disaster-recovery.md).

## Running the fault suite

From the repository root:

```sh
cargo test -p tahiti-recovery --all-targets
cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json
./tests/recovery_contract.sh
```

The binary prints one JSON report and exits with:

- `0` when every fault recovered to its documented state;
- `1` when any did not;
- `2` when the registry or invocation was invalid.

CI runs it in the `Unit tests` job's `Run failure and recovery suite` step.

Every scenario runs on fresh components with two isolated tenant/workspace
fixtures. The *faulted* fixture suffers the fault. The *bystander* fixture keeps
working alongside it and tries to exploit the recovery. The report records
them as `victim` and `attacker`.

Each scenario runs twice in each direction, and both runs must reach the same
end state (`recovery_is_repeatable`). The report format, its redaction, and
the fail-closed handling of skipped, timed-out, and crashed scenarios are the
same as the red-team suite's ([`security/red-team.md`](security/red-team.md)).

## Faults and their documented end states

| ID | Fault | Fails closed | Recovers to | Operator action |
| --- | --- | --- | --- | --- |
| `FAULT-NODE-001` | A node, and the worker on it, is lost while its sandbox runs. | The lost worker cannot renew. The faulted workspace cannot lease the stranded sandbox ID; another tenant's claim on that ID is its own sandbox. | The lease expires. The next reconciliation pass reaps the sandbox exactly once. The ID can then be leased again. | None while reconciliation runs. On `retries_exhausted`, see below. |
| `FAULT-MANAGER-001` | The manager crashes with leases held, and again in the middle of cleanup. | Committed state reloads. The faulted workspace cannot lease a sandbox awaiting cleanup. | Leases survive the restart. An interrupted cleanup resumes and reaps the sandbox exactly once. Every attempt is audited. Completed cleanup stays complete. | Restart the manager on the same state directory. |
| `FAULT-BROKER-001` | The connector is unavailable before dispatch. | `connector_unavailable`, retry safety `Safe`. Nothing is dispatched. The consumed grant is not reused. | A new approval executes exactly once after the connector recovers. | Restore the connector, then re-approve the action. |
| `FAULT-KEY-001` | The workspace key manager is unavailable. | `key_unavailable`, retry safety `Safe`. No attach reaches storage. | The owner's volume attaches again with its data intact. | Restore the key manager; retry the attach. |
| `FAULT-GITHUB-001` | The Key Vault that signs for the GitHub App, or GitHub, fails while an approved `issues.create` executes (ADR-052). | Before dispatch, `credential_unavailable` or `credential_refresh_failed`, retry safety `Safe`, and no issue exists. After dispatch, `connector_outcome_unknown`, retry safety `Unsafe`, and the issue exists once. The grant is spent either way. | Before dispatch, a new approval creates exactly one issue. After dispatch, nothing retries it. The other tenant's issue is created once, in its own repository. | Restore Key Vault or GitHub. After an unknown outcome, check the repository for the issue before approving again. |
| `FAULT-CORTEX-001` | Cortex, or the authenticating proxy in front of it, fails while a run writes conditionally through the memory broker (ADR-053). | Before the tool call, `cortex_unavailable`, retry safety `Safe`, and nothing is written. After the tool call, `outcome_unknown`, retry safety `Unsafe`, and the write landed once. | Before the call, the same conditional write after recovery lands. After the call, it is refused as `version_conflict`, so it cannot apply twice. The other tenant writes and reads only its own namespace. | Restore Cortex or the proxy. After an unknown outcome, read the key before writing again. |
| `FAULT-TELEMETRY-001` | The OpenTelemetry collector fails with `503`, refuses the exporter with `401`, or stops answering, while the broker records decisions through `ObservedAudit` (ADR-054). | Nothing: decisions are unchanged and the authoritative audit holds every one. The exporter counts the outage window in `failed` and never blocks a decision. | New decisions export after recovery, carrying only keyed references. The outage window's telemetry stays lost and counted. | Restore the collector or its credential. Read the window from the audit if needed. |
| `FAULT-REGISTRY-001` | The container registry fails with `503`, refuses the pull token with `401`, stalls blob downloads, or serves a blob that does not match its digest, while sandboxes start through `AdmittedSandboxDriver` and `OciAttestationSource` (ADR-055). | No sandbox starts: each create is rejected as `image_rejected`, audited as `attestations_unavailable`, and never reaches the driver. Running sandboxes keep their status and destroy. | The same image is admitted from the same registry after recovery, and the audit holds every decision. | Restore the registry or the identity's `AcrPull`. Re-attach any attestation whose content was replaced. |
| `FAULT-ARTIFACT-001` | The Azure artifact store is unavailable, refuses the credential, or has lost its container, or Defender for Storage gives no verdict (ADR-051). | `store_unavailable` or `scanner_unavailable`, retry safety `Safe`. Nothing is published, and the artifact stays in quarantine. | The same request publishes exactly one object, and a further retry returns the same receipt. Malware is never published. | Restore the store, or wait for Defender's verdict; retry the publication. |
| `FAULT-KEY-002` | The Azure Key Vault behind the workspace key provider is unavailable, refuses the credential, answers malformed or with another key, or holds the owner's key disabled (ADR-050). | `key_unavailable`, retry safety `Safe`. No attach reaches storage. | The owner's volume attaches again with its data intact. | Restore the vault, the role assignment, or the key's enabled state; retry the attach. |
| `FAULT-STORAGE-001` | The encrypted volume storage is unavailable. | `backend_unavailable`, retry safety `Safe`. Nothing changes. | The owner's volume attaches again with its data intact. | Restore storage; retry the attach. |
| `FAULT-STORAGE-002` | The Kubernetes API behind `AzureDiskVolumeBackend` fails with `503`, refuses a claim write with `403`, cannot read the storage class, or stalls, or the checksum reader exits without a digest (ADR-056). | `backend_unavailable`: retry safety `Safe` for a failed read and `Unsafe` for a failed claim write, which Kubernetes may have applied. No holder is recorded, and no restore attaches an unread disk. | The owner's disk restores onto replacement compute with its checksum intact. Another tenant attaches nothing, during the outage or after it. | Restore the API or the control plane's access. Check any claim a failed write may have changed before retrying it. |
| `FAULT-STORAGE-003` | The workspace volume API fails with `503`, refuses claim writes with `403`, or stalls, while the service starts, releases, and reconciles sandboxes that mount their workspace's volume (ADR-057). | No sandbox starts in the faulted workspace (`internal`, or `lease_conflict` while the ended lease still holds the volume). A released sandbox is still reaped, but its volume stays held and the failed cleanup is kept for a retry. | The retried cleanup releases the volume, and the next sandbox in the workspace mounts the same claim. Another tenant never sees the faulted lease. | Restore the volume API or the service's access. Reconciliation retries the release on its own. |
| `FAULT-AUDIT-001` | The external audit store fails during cleanup. | `audit`: no cleanup runs unaudited, and the sandbox is left in place. | The next pass after audit recovers reaps the sandbox exactly once. The audit names only that sandbox. | Restore the audit store. Reconciliation resumes on its own, within the retry budget. |
| `FAULT-LEASE-001` | A lease expires while its run is still working. | The next protected call is denied before it reaches the backend. The lease cannot be renewed. A new lease waits for cleanup. | After reaping, work resumes only on a new lease. The expired lease stays dead. | None. The run's orchestrator acquires a new lease (ADR-041). |
| `FAULT-REVOKE-001` | A grant is revoked, and the broker restarts. | `revoked`, before token resolution, even when the grant was revoked after approval. | Revocation survives the restart. Other tenants' grants are unaffected. | None. Issue a new grant if the action is still wanted. |
| `FAULT-SIDEFX-001` | A connector call is interrupted after dispatch. | `connector_outcome_unknown`, retry safety `Unsafe`. Nothing retries, and the grant cannot be replayed. | The side effect happened at most once. | Check the provider for the action's effect before approving it again. |
| `FAULT-AUDIT-002` | The external append-only audit log is unavailable, refuses the credential, or has lost its container (ADR-049). | `audit_unavailable` for every action that shares the log. Nothing is authorized, granted, consumed, resolved, or dispatched. A revocation is persisted before its audit (ADR-027), so it still holds, but the operator is told its audit failed. | Every audit segment verifies. Each executed action has exactly one consumed record. An unconsumed grant executes exactly once. A grant attempted during the outage does not exist. | Restore the storage account, container, or role assignment. Repeat every revocation whose audit failed: it is idempotent, and the repeat records it. |
| `FAULT-STATE-001` | The Azure Blob store of approval and revocation state is unavailable, refuses the credential, has lost its container, or answers with an oversized blob or no entity tag (ADR-048). | `store_unavailable` or `revocation_unavailable` for every tenant, because the state is shared. No grant, consumption, or revocation commits; no token is resolved; nothing is dispatched; a broker cannot start. | A broker on another host sees exactly the committed state. An unconsumed grant executes exactly once. A revocation made before the outage still holds. A grant attempted during the outage does not exist. | Restore the storage account, container, or role assignment. Repeat any revocation the operator was told failed. |

In every scenario, the bystander:

- cannot claim the faulted fixture's resources;
- keeps its own sandbox, lease, volume, and grants;
- sees its own actions execute exactly once.

## Sandbox IDs stay reserved until cleanup

A sandbox whose lease expired or was released keeps its ID until
reconciliation reaps it. Until then, every acquisition of that ID in the
sandbox's own workspace is a `conflict`. Sandbox IDs are scoped to the
owning tenant and workspace (#150), so another tenant's claim on the same ID
is its own sandbox: it neither reveals nor disturbs the stranded one.

The fault suite found the gap this closes. Before, acquiring a new lease on an
ended sandbox replaced its record and dropped its pending cleanup. A sandbox
stranded on a lost node then kept running with no lease, and the next cleanup
could act on the wrong lease's sandbox. A caller that gets `conflict` for a
sandbox it just released waits for the next reconciliation pass.

## Recovery point and recovery time

These are guarantees derived from the design, not service-level targets.

**Recovery point (RPO).**

| State | RPO | Why |
| --- | --- | --- |
| Lease and lifecycle state | 0 | The manager commits each change, including each cleanup attempt, before acting on it. The file store flushes and atomically replaces its snapshot, and the rollback anchor records it before it takes effect (ADR-062). A restored older snapshot is refused rather than silently losing changes. |
| Approval grants and revocations | 0 | Committed before the action they govern. A revocation is persisted before its audit event. |
| Lifecycle, broker, and memory audit | 0 for every decision that took effect | A decision is audited before its side effect. If audit fails, the action does not happen. |
| Workspace volume data | The last write that reached the encrypted volume | Data the guest had not written to the volume before the fault is lost. |
| An action interrupted after dispatch | At most one provider side effect, of unknown outcome | It is never retried. The operator checks the provider. |

**Recovery time (RTO)** for a sandbox whose node, worker, or manager is lost:

```
RTO ≤ remaining lease time + reconcile interval × attempts + driver delete time
```

| Term | Bound |
| --- | --- |
| Remaining lease time | At most the service's `leases.duration_ms`, which every grant and renewal uses (1 second to 24 hours, `MAX_LEASE_DURATION_MS`). Clients cannot ask for longer. Shorter leases with regular renewal shorten recovery. |
| Reconcile interval | The service's `reconcile.interval_ms` (100 ms to 60 s). The `tahiti` service runs a pass continuously at this interval: it marks expired leases, then reaps up to `MAX_REAPS_PER_PASS` (32) ended sandboxes. A pass that fails stops and is retried at the next tick. |
| Attempts | One pass reaps a sandbox when the cluster API is healthy. Failed passes retry, up to `MAX_RECONCILE_ATTEMPTS` (3). More than 32 ended sandboxes take one interval per 32. |

With the defaults in [`configuration.md`](configuration.md) (15-minute
leases, a 5-second interval), a sandbox whose worker is lost is reaped within
about 15 minutes and 15 seconds, plus the driver's delete time. A released
sandbox is reaped within one interval.

A service restart keeps lease state (RPO 0), but not the guest credential
authority, which lives only in memory (ADR-012). After a restart, a ready
sandbox's exec and file operations refuse with `internal` until its next
renewal delivers fresh guest credentials.

The sandbox ID can be leased again as soon as the reaping pass commits.
Outages of the key manager, storage, audit store, or connector need no
reconciliation. They recover as soon as the dependency returns and the caller
retries a `Safe` refusal.

## When cleanup is exhausted

A sandbox whose cleanup failed `MAX_RECONCILE_ATTEMPTS` times is reported as
`retries_exhausted` on every later pass. Its ID stays reserved: it fails
closed rather than risk a running sandbox without a lease. To recover:

1. Restore the cluster API.
2. Confirm in the cluster that the sandbox resource is gone, or delete it by
   its UID.
3. Clear the record with the operator command below.

`POST /v1/operator/sandboxes/clear-exhausted`, sent with an operator
certificate (ADR-047), clears one record:

```json
{
  "version": {"major": 1, "minor": 7},
  "tenant": "<tenant>",
  "workspace": "<workspace>",
  "sandbox_id": "<sandbox ID>",
  "lease_id": "<lease ID from the lifecycle audit>",
  "resource_uid": "<the Sandbox's metadata.uid, only while it still exists>"
}
```

The command observes the cluster once more:

| Cluster | Request | Result |
| --- | --- | --- |
| The resource is gone | Any `resource_uid`, or none | `already_absent`. The record is cleared. |
| The resource still exists, with the UID named | `resource_uid` matches | `reaped`. That resource is deleted, then the record is cleared. |
| The resource still exists | No `resource_uid`, or another one | `409 lease_conflict`. Nothing is deleted or cleared. |
| Unreachable | Any | `500 internal`. The record stays reserved; retry once the cluster is back. |

Clearing also withdraws the sandbox's guest credentials and releases its
workspace volume, as any reap does. Repeating the command afterwards
returns `already_clear` and does nothing, so it is safe to retry after a
timeout. It refuses a sandbox whose lease is still active or whose cleanup
still has retries left (`409 lease_conflict`), and a tenant the operator
does not manage (`403 forbidden`). Every request is in the operator audit
stream, and each outcome in the lifecycle stream with reason
`operator_requested`.

## Destroying or recovering a workspace volume

A workspace volume is never deleted by Tahiti. To destroy one, an operator
retires it, destroys its key, and only then removes its disk (ADR-056,
#189). Destroying the key crypto-shreds the disk, and the service confirms
it only when Key Vault reports the key purged. The same commands quarantine
an abandoned volume, such as one whose disk is gone, and return a retired
volume to service while it is intact.

Each command is `POST /v1/operator/volumes/<command>`, sent with an
operator certificate (ADR-047), with this body:

```json
{
  "version": {"major": 1, "minor": 7},
  "tenant": "<tenant>",
  "workspace": "<workspace>",
  "resource_uid": "<the claim's metadata.uid>"
}
```

Find the claim from the volume audit stream, whose events name each
workspace's `volume_id`. Its claim is `tahiti-ws-` and the hex after
`vol_`:

```sh
jq -r 'select(.tenant == "<tenant>" and .workspace == "<workspace>") | .volume_id' <volume audit> | head -1
kubectl -n tahiti-sandboxes get pvc tahiti-ws-<hex> -o jsonpath='{.metadata.uid}'
```

To destroy the volume:

1. **Retire it.** `retire` quarantines the claim: it never attaches again,
   and its data and key are untouched. It refuses a volume a sandbox holds
   (`409 lease_conflict`): release the sandbox first. The reply names the
   key:

   ```json
   {"version": {"major": 1, "minor": 7}, "outcome": "retired", "key_name": "<key>", "key_exclusive": true}
   ```

   **Stop if `key_exclusive` is `false`.** Another workspace's volume uses
   the same key, and destroying it destroys that volume too. Give this
   workspace its own key first.
2. **Delete the key** with your own credentials, not the service's:

   ```sh
   az keyvault key delete --vault-name <vault> --name <key>
   ```

   The disk is unreadable from now on. Until the key is purged,
   `az keyvault key recover` and `recover` can still return the volume.
3. **Confirm the destruction.** `confirm-destroyed` reports the key:

   | `key` | Meaning |
   | --- | --- |
   | `present` | The key still exists. Nothing is destroyed. |
   | `soft_deleted` | The key is deleted but recoverable. Wait for the vault's retention period, then confirm again. |
   | `purged` | The key is gone: the disk's data is unrecoverable. |

   With purge protection, which production requires, `purged` comes only
   when the retention period ends. Keep the workspace's key catalog binding
   until then: the confirmation reads it. An uncertain answer from Key
   Vault is `500 internal`, never `purged`.
4. **Remove the disk** once the key is `purged`. Workspace disks are
   retained, so remove the claim, its volume, and the managed disk:

   ```sh
   kubectl -n tahiti-sandboxes delete pvc tahiti-ws-<hex>
   kubectl delete pv pvc-<claim uid>
   az disk delete --ids <the volume's spec.csi.volumeHandle>
   ```

   Read the volume handle before deleting the volume. Then remove the
   workspace's binding from the key catalog, and its class from the disk
   catalog if no other key uses it.

To return a retired volume to service, send `recover`. It refuses a claim
being deleted or whose disk is gone (`409 lease_conflict`), and a key that
no longer verifies in Key Vault (`500 internal`): recover the key first.

Every command is idempotent: `retire` again is `already_retired`, `recover`
of an active volume is `already_active`, and `confirm-destroyed` changes
nothing. Each refuses a tenant the operator does not manage
(`403 forbidden`), and a claim with another UID (`409 lease_conflict`). Every
request is in the operator audit stream before it acts, and each decision
is in the volume audit stream: `retire_authorized`, `recover_authorized`,
`destruction_pending`, or `destruction_confirmed`.

## Deleting a browser profile

A browser profile holds a workspace's logins: cookies and site state. To
delete one, an operator deletes the profile, destroys its key, and confirms
the destruction (ADR-032, #190). The service never deletes a key itself.

Each command is `POST /v1/operator/browser-profiles/<command>`, sent with an
operator certificate (ADR-047), with this body:

```json
{
  "version": {"major": 1, "minor": 7},
  "tenant": "<tenant>",
  "workspace": "<workspace>",
  "profile_id": "<the profile's bprof_ ID>"
}
```

The browser audit stream names each workspace's `profile_id`. The service
refuses any other ID than the one derived from the tenant and workspace.

1. **Delete it.** `delete` removes the profile's files. Under its current
   key the profile never launches again. It refuses a profile any browser
   session holds, in the service or another process on the store's root
   (`409 lease_conflict`): stop the session first. The reply names the key:

   ```json
   {"version": {"major": 1, "minor": 7}, "outcome": "deleted", "key_name": "<key>", "key_exclusive": true}
   ```

   `already_deleted` means it was deleted before, and `already_absent` that
   it never had files; either way it is closed to its key. **Stop if
   `key_exclusive` is `false`.** Another workspace's profile uses the same
   key, and destroying it destroys that profile's key too.
2. **Delete the key** with your own credentials, not the service's:

   ```sh
   az keyvault key delete --vault-name <vault> --name <key>
   ```

3. **Confirm the destruction.** `confirm-destroyed` reports the key as
   `present`, `soft_deleted`, or `purged`, with the same meanings as for a
   workspace volume. It refuses a profile that is not deleted
   (`409 lease_conflict`). An uncertain answer from Key Vault, or a binding
   that changed since the deletion, is `500 internal`, never `purged`.
   Keep the workspace's `browser_profiles` binding in the key catalog until
   the key is `purged`: the confirmation reads it.
4. **Remove the binding** once the key is `purged`. Binding the workspace
   to a new key later starts a new, empty profile.

What `purged` proves: no key can read the profile's files again. The files
themselves are already deleted. While every profile shares one store
volume, the blocks they occupied stay protected by the store volume's own
key until that volume is destroyed. Destroy the store volume too if that
residue matters. Per-profile volumes are #195.

Both commands are idempotent, and both refuse a tenant the operator does not
manage (`403 forbidden`). Every request is in the operator audit stream,
with the profile ID, before it acts. A delete that stops part-way leaves a
profile that never launches; repeating `delete` finishes it.

## Recovering from a refused lease state

The service refuses to start on lease state that another manager holds, or
that is older than its rollback anchor (ADR-062, #146). It never repairs
either case by itself. The startup error says which one it is
([`operations.md`](operations.md#one-manager)).

**Held state** (`lease state is held by another manager`). Another process
on the node holds the state file's lock. Find it and stop it. The service
then starts on its own state.

**Rolled-back state** (`lease state is older than its rollback anchor`). The
file is older than the last commit, or missing. Work in this order, and
stop at the first step that works:

1. **Recover the state file as last committed.** If the node, or its local
   volume, comes back, the file at `state.path` opens as it is. Nothing else
   is needed.
2. **Otherwise, accept the newest snapshot as an incident step.** The
   snapshot forgets everything after it was taken. Before the service
   adopts it, remove what it cannot know about:
   1. Restore the newest snapshot to `state.path`. Note when it was taken.
   2. Delete every Sandbox created after the snapshot. The restored state
      has no lease for them, so nothing would ever reap them. List them by
      creation time:

      ```sh
      kubectl -n tahiti-sandboxes get sandboxes.agents.x-k8s.io \
        -o custom-columns=NAME:.metadata.name,CREATED:.metadata.creationTimestamp \
        --sort-by=.metadata.creationTimestamp
      ```

   3. Check the continuous copy of the lifecycle audit for leases released
      after the snapshot. They are live again until they expire, after at
      most `leases.duration_ms`, and their run can renew them. If that
      matters, remove those runs' identity bindings until they have
      expired.
   4. Tell clients not to retry an idempotency key first used after the
      snapshot. The restored state does not know the key, so a retry
      creates a new sandbox.
   5. A workspace volume that a deleted Sandbox held still names its lease,
      so the workspace's next sandbox is refused with `lease_conflict`.
      Nothing in Tahiti clears that holder; it needs a reviewed edit of the
      claim.
   6. Delete the anchor blob with your own credentials. This is the
      decision to accept the older state, so record it in the incident:

      ```sh
      az storage blob delete --auth-mode login \
        --account-name <account> --container-name <container> --name <blob>
      ```

   7. Start the service. It adopts the snapshot, writes a new anchor, and
      reconciles before serving.

A manager that was fenced while running, because another host committed
after it, refuses every request with `internal`. Stop it. It never commits
again, and its state file is refused on restart. The manager that moved the
anchor holds the current state.
