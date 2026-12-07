#!/usr/bin/env bash
# Phase 2 exit gate. Requires Linux and TAHITI_QUOTA_DIR naming a writable
# directory on a filesystem of at most a few MiB (see docs/phase2-exit-gate.md).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 2 exit gate failed: %s\n' "$1" >&2
  exit 1
}

# Process containment and the fork-storm budget are Linux behaviors.
[[ "$(uname -s)" == Linux ]] || fail 'the gate must run on Linux'
export TAHITI_REQUIRE_QUOTA_TEST=1

# The unit tests start the tahiti-guest binary as their exec shim.
cargo build --quiet -p tahiti-guest-channel --bins

# Runs one exact test and fails unless it ran and passed: a renamed or
# platform-skipped test must not let the gate pass silently.
run_exact() {
  local package="$1" target="$2" name="$3" output
  if ! output="$(cargo test --quiet -p "${package}" ${target} "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

guest() { run_exact tahiti-guest-channel "--test $1" "$2"; }
guest_unit() { run_exact tahiti-guest-channel --lib "tests::$1"; }
files_unit() { run_exact tahiti-guest-channel --lib "files::tests::$1"; }
driver_unit() { run_exact tahiti-driver-k8s --lib "tests::$1"; }

# End to end: one lease-bound guest runs commands and confined file operations.
guest guest_gate phase_two_gate_runs_commands_and_confined_file_operations
guest guest_channel authorized_manager_health_checks_matching_guest
guest guest_exec id_fixture_streams_non_root_identity_and_exit_status
guest guest_writes writes_round_trip_with_matching_checksums_in_nested_directories

# Channel identity: other sandboxes, stale certificates, and strangers are denied.
guest guest_channel manager_credential_for_other_sandbox_is_denied
guest guest_channel stale_certificate_is_denied_and_rotation_restores_channel
guest guest_channel mismatched_lease_is_denied
guest guest_channel unauthenticated_caller_is_denied

# Shell injection.
guest guest_exec shell_injection_string_is_a_literal_argument
guest guest_exec unauthorized_cwd_is_rejected
guest_unit guest_rejects_unauthorized_exec_independently_of_manager

# Process escape.
guest guest_exec detached_descendants_cannot_escape_the_command
guest guest_exec children_cannot_outlive_a_command_that_exits
guest guest_exec cancellation_stops_the_process_tree_with_a_stable_result
guest guest_exec lease_end_cancels_a_running_command

# Quota bypass.
guest guest_fork_storm fork_storm_remains_within_the_process_budget
guest guest_exec oversized_output_is_bounded_deterministically
guest guest_exec file_size_budget_is_enforced
guest guest_quota disk_quota_exhaustion_fails_safely_and_leaves_targets_intact

# Path escape.
guest guest_files traversal_and_absolute_paths_are_rejected
guest guest_files symlinks_cannot_escape_the_workspace
guest guest_files hardlinks_cannot_expose_outside_files
guest guest_files toctou_swaps_cannot_escape_the_workspace
guest guest_writes writes_and_directories_cannot_escape_the_workspace
guest guest_writes toctou_swaps_cannot_redirect_writes_outside_the_workspace
guest_unit guest_rejects_unsafe_file_requests_independently_of_manager
guest_unit guest_commits_only_complete_checksummed_writes

# External egress: no sandbox exists, or is reported, without deny-all isolation.
driver_unit isolation_policy_denies_all_traffic_for_every_sandbox_pod
driver_unit sandboxes_are_created_only_after_isolation_is_in_place
driver_unit weakened_or_missing_isolation_blocks_create_and_ready
driver_unit vetted_template_is_hardened_owned_and_pinned_to_kata

# Credential exposure.
guest guest_channel guest_bundle_contains_no_control_plane_credential
guest guest_channel guest_refuses_to_start_privileged_or_with_ambient_credentials
guest guest_channel bundle_file_must_be_owner_only
guest guest_binary guest_binary_refuses_ambient_credentials_and_bad_arguments
guest guest_exec environment_is_cleared_for_commands
guest guest_exec file_audit_sink_is_owner_only_and_redacted
guest guest_writes write_errors_do_not_disclose_paths

# Atomic write follow-ups (#77): a crash leaves nothing, a failure after
# publication is unconfirmed, and every write is audited before effect.
files_unit linux_write_leaves_no_named_entry_while_streaming
files_unit linux_replace_window_leaves_only_a_complete_temporary
guest guest_binary killing_the_helper_mid_write_leaves_no_entry
files_unit directory_fsync_failure_after_publish_is_unconfirmed
files_unit identity_check_failure_after_publish_is_unconfirmed
guest guest_writes lost_reply_after_full_upload_is_unconfirmed
guest_unit a_failure_after_the_final_chunk_is_handed_over_is_unconfirmed
guest guest_writes terminal_audit_failure_after_a_failure_keeps_the_original_error
guest guest_writes file_audit_is_recorded_before_the_guest_is_contacted
guest guest_writes each_file_operation_records_started_then_one_terminal_outcome
guest guest_writes file_audit_never_contains_the_path

printf 'Phase 2 exit gate passed\n'
