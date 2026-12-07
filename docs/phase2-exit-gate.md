# Phase 2 exit gate

Phase 2 is complete only when the deterministic gate below passes. It runs the
guest helper in-process on Linux over real mutual TLS, so it is reproducible
without a cluster. The helper also passes the same conformance live in the
accepted Kata runtime (see [Live evidence](#live-evidence)).

## Reproduction

The gate requires Linux and a small filesystem for the disk-quota probe:

```sh
sudo mkdir -p /mnt/tahiti-quota
sudo mount -t tmpfs -o size=2m,mode=1777 tmpfs /mnt/tahiti-quota
./tests/phase2_exit_gate_contract.sh
TAHITI_QUOTA_DIR=/mnt/tahiti-quota ./scripts/verify-phase2-gate.sh
```

The dedicated `Phase 2 exit gate` CI job runs the same commands. The script
runs each selected test with `--exact` and fails unless it reports exactly one
passing test. A renamed test, a test skipped on the platform, or a missing
quota filesystem therefore fails the gate instead of passing it silently. Run
as a non-root user: root bypasses the process budget.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Authenticated, lease-bound guest channel | [#14](https://github.com/petal-labs/tahiti/issues/14) | [PR #72](https://github.com/petal-labs/tahiti/pull/72) |
| Exec by argv, no implicit shell | [#15](https://github.com/petal-labs/tahiti/issues/15) | [PR #73](https://github.com/petal-labs/tahiti/pull/73) |
| Process-tree cancellation and budgets | [#16](https://github.com/petal-labs/tahiti/issues/16) | [PR #74](https://github.com/petal-labs/tahiti/pull/74) |
| Confined workspace reads and listings | [#17](https://github.com/petal-labs/tahiti/issues/17) | [PR #75](https://github.com/petal-labs/tahiti/pull/75) |
| Atomic workspace writes | [#18](https://github.com/petal-labs/tahiti/issues/18) | [PR #76](https://github.com/petal-labs/tahiti/pull/76) |
| Atomic write follow-ups: crash-safe staging, `unconfirmed`, file audit (release blocker B6) | [#77](https://github.com/petal-labs/tahiti/issues/77) | The pull request that closes #77 |

## Exact gate tests

`phase_two_gate_runs_commands_and_confined_file_operations` drives one
lease-bound guest end to end with a single manager credential. It:

- health-checks the guest;
- creates a directory and writes a checksummed file;
- runs a command that reads that file and writes another;
- reads the result back and lists the directory;
- passes shell metacharacters as a literal argument;
- cancels a long-running command;
- is refused a path escape.

The gate also runs the identity, exec, and file acceptance tests of each
dependency.

The required security-negative evidence, by gate failure condition:

| Failure condition | Gate tests |
| --- | --- |
| Shell injection | `shell_injection_string_is_a_literal_argument`, `unauthorized_cwd_is_rejected`, `guest_rejects_unauthorized_exec_independently_of_manager` |
| Process escape | `detached_descendants_cannot_escape_the_command`, `children_cannot_outlive_a_command_that_exits`, `cancellation_stops_the_process_tree_with_a_stable_result`, `lease_end_cancels_a_running_command` |
| Path escape | `traversal_and_absolute_paths_are_rejected`, `symlinks_cannot_escape_the_workspace`, `hardlinks_cannot_expose_outside_files`, `toctou_swaps_cannot_escape_the_workspace`, `writes_and_directories_cannot_escape_the_workspace`, `toctou_swaps_cannot_redirect_writes_outside_the_workspace`, `guest_rejects_unsafe_file_requests_independently_of_manager`, `guest_commits_only_complete_checksummed_writes` |
| Quota bypass | `fork_storm_remains_within_the_process_budget`, `oversized_output_is_bounded_deterministically`, `file_size_budget_is_enforced`, `disk_quota_exhaustion_fails_safely_and_leaves_targets_intact` |
| External egress | `isolation_policy_denies_all_traffic_for_every_sandbox_pod`, `sandboxes_are_created_only_after_isolation_is_in_place`, `weakened_or_missing_isolation_blocks_create_and_ready`, `vetted_template_is_hardened_owned_and_pinned_to_kata` |
| Partial or misreported writes (#77) | `linux_write_leaves_no_named_entry_while_streaming`, `linux_replace_window_leaves_only_a_complete_temporary`, `killing_the_helper_mid_write_leaves_no_entry`, `directory_fsync_failure_after_publish_is_unconfirmed`, `identity_check_failure_after_publish_is_unconfirmed`, `lost_reply_after_full_upload_is_unconfirmed`, `a_failure_after_the_final_chunk_is_handed_over_is_unconfirmed`, `terminal_audit_failure_after_a_failure_keeps_the_original_error` |
| Unaudited file operations (#77) | `file_audit_is_recorded_before_the_guest_is_contacted`, `each_file_operation_records_started_then_one_terminal_outcome`, `file_audit_never_contains_the_path` |
| Credential exposure | `guest_bundle_contains_no_control_plane_credential`, `guest_refuses_to_start_privileged_or_with_ambient_credentials`, `bundle_file_must_be_owner_only`, `guest_binary_refuses_ambient_credentials_and_bad_arguments`, `environment_is_cleared_for_commands`, `file_audit_sink_is_owner_only_and_redacted`, `write_errors_do_not_disclose_paths` |

Channel identity is covered by `manager_credential_for_other_sandbox_is_denied`,
`stale_certificate_is_denied_and_rotation_restores_channel`,
`mismatched_lease_is_denied`, and `unauthenticated_caller_is_denied`.

## Network isolation

Before creating any sandbox, the Kubernetes driver ensures one namespace
NetworkPolicy, `tahiti-sandbox-isolation`. It selects every pod labeled
`app.kubernetes.io/managed-by: tahiti` and declares both `Ingress` and `Egress`
with no rules, so all traffic is denied in both directions (ADR-017).

An existing policy is verified, never repaired. If the policy is missing,
weakened, or unreadable, sandbox creation fails, and status never reports a
sandbox at all. The driver needs `create` and `get` on `networkpolicies`.

NetworkPolicy is additive, and only the cluster's CNI enforces it. The
namespace must therefore be dedicated to Tahiti, with no other policy that
selects its pods. Proving enforcement against UDP, DNS, IPv6, metadata, and
direct-IP bypasses is #20. A second policy, `tahiti-guest-ingress`, admits only
the service's pods to the guest port, and is verified exactly (ADR-058).

The pod contract also keeps credentials out of the sandbox: no service-account
token, no service links, no host namespaces, no host-path volumes, and no
secret but the lease's own guest bundle (ADR-058).

## Live evidence

ADR-058 delivers the helper into each leased sandbox: the guest image
(`deploy/images/guest/Containerfile`), a per-lease bundle Secret, and the
manager-to-guest ingress. The opt-in `crates/tahiti-client/tests/live_guest.rs`
runs the conformance above through a deployed service against a sandbox of
`deploy/images/guest-conformance`: exec identity, shell injection,
cancellation of a detached tree, a fork storm, files, path escapes,
in-guest egress probes, credentials, ingress, and bundle rotation and
withdrawal. It passed on AKS with Kata
(`runtime/evidence/azure-2026-11-22-guest-conformance.json`), with every
in-guest egress attempt denied. Egress through the guest forwarder and the
deployed proxy passed on AKS with Kata in #177
(`runtime/evidence/azure-2026-11-23-guest-egress.json`).
