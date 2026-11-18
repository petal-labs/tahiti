# Phase 5 exit gate

Phase 5 is complete only when the deterministic gate below passes. It proves
that encrypted workspace bytes survive compute eviction, resume admits exactly
one freshly authorized writer, disk-only restore cannot resurrect credentials,
and only scanned immutable bytes cross the artifact boundary.

## Reproduction

Run from the repository root:

```sh
./tests/phase5_exit_gate_contract.sh
./scripts/verify-phase5-gate.sh
```

The dedicated `Phase 5 exit gate` CI job runs the same commands. The verifier
runs every selected test with `--exact` and fails unless exactly one test ran
and passed, preventing renamed or filtered-out security tests from silently
weakening the gate.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Encrypted workspace volume ownership | [#32](https://github.com/petal-labs/tahiti/issues/32) | [PR #94](https://github.com/petal-labs/tahiti/pull/94) |
| Durable pause and freshly authorized resume | [#33](https://github.com/petal-labs/tahiti/issues/33) | [PR #95](https://github.com/petal-labs/tahiti/pull/95) |
| Secret-free disk snapshot manifests | [#34](https://github.com/petal-labs/tahiti/issues/34) | [PR #96](https://github.com/petal-labs/tahiti/pull/96) |
| Quarantined immutable artifact publication | [#35](https://github.com/petal-labs/tahiti/issues/35) | [PR #97](https://github.com/petal-labs/tahiti/pull/97) |

## Lifecycle evidence

`workspace_checksum_survives_pause_reclaim_and_fresh_lease_resume` exercises
the Phase 5 lifecycle across the real manager and workspace boundaries:

1. A verified workload identity claims and attaches its encrypted volume.
2. The old writer stores bytes and records their checksum.
3. Pause revokes the old lease, persisted state survives manager restart, and
   reconciliation reclaims the old compute.
4. A new verified run receives a fresh lease and exclusively reattaches the
   same volume.
5. The checksum is unchanged, the old attachment is unusable, and only one
   volume exists.

## Negative and fault evidence

| Gate failure condition | Exact gate tests |
| --- | --- |
| Cross-workspace attach or data observation | `workspace_cannot_attach_another_workspaces_volume_or_observe_its_data` |
| Stale authorization or overlapping writer | `pause_survives_restart_reclaims_compute_and_requires_fresh_resume_authorization`, `concurrent_resumes_produce_exactly_one_active_writer` |
| Secret-bearing or incorrect restore | `disk_manifest_restores_expected_files_without_secret_state` |
| Manifest, key, policy, workspace, image, or disk tampering | `tampered_cross_workspace_and_stale_manifests_fail_before_attach` |
| Missing checksum, provenance, audit, consumer verification, or idempotency | `clean_file_publishes_once_with_checksum_provenance_and_audit` |
| Symlink, hardlink, malware, oversized, or cross-workspace artifact exfiltration | `links_malware_oversize_and_cross_workspace_access_remain_quarantined_or_blocked` |
| Source replacement or concurrent publication race | `source_replacement_and_concurrent_retries_cannot_change_published_bytes` |
| Cancellation, expiry, scanner, quarantine, audit, or store outage | `cancellation_expiry_and_dependency_failures_never_publish_and_retain_quarantine` |

All selected denials use redacted errors and publish or attach nothing. Audit
uncertainty fails closed. Snapshot manifests contain only disk reconstruction
metadata and an integrity checksum; they exclude tokens, credentials, browser
profiles, process memory, grants, and raw key references. Artifact failures
retain immutable quarantine evidence for a safe retry.
