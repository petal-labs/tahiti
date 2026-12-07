#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 2 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  local file="$1"
  local pattern="$2"
  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

assert_file scripts/verify-phase2-gate.sh
assert_file docs/phase2-exit-gate.md

assert_contains .github/workflows/ci.yml 'name: Phase 2 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase2_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase2-gate.sh'
assert_contains README.md './scripts/verify-phase2-gate.sh'

# The gate must fail closed when a selected test does not run.
assert_contains scripts/verify-phase2-gate.sh 'test result: ok. 1 passed'
assert_contains scripts/verify-phase2-gate.sh 'TAHITI_REQUIRE_QUOTA_TEST=1'

for test_name in \
  phase_two_gate_runs_commands_and_confined_file_operations \
  shell_injection_string_is_a_literal_argument \
  detached_descendants_cannot_escape_the_command \
  fork_storm_remains_within_the_process_budget \
  disk_quota_exhaustion_fails_safely_and_leaves_targets_intact \
  toctou_swaps_cannot_escape_the_workspace \
  toctou_swaps_cannot_redirect_writes_outside_the_workspace \
  weakened_or_missing_isolation_blocks_create_and_ready \
  guest_refuses_to_start_privileged_or_with_ambient_credentials \
  guest_bundle_contains_no_control_plane_credential; do
  assert_contains scripts/verify-phase2-gate.sh "${test_name}"
  assert_contains docs/phase2-exit-gate.md "${test_name}"
done

# The atomic write follow-ups (#77): crash-safe staging, unconfirmed
# post-publication failures, and audited writes.
for test_name in \
  linux_write_leaves_no_named_entry_while_streaming \
  linux_replace_window_leaves_only_a_complete_temporary \
  killing_the_helper_mid_write_leaves_no_entry \
  directory_fsync_failure_after_publish_is_unconfirmed \
  identity_check_failure_after_publish_is_unconfirmed \
  lost_reply_after_full_upload_is_unconfirmed \
  a_failure_after_the_final_chunk_is_handed_over_is_unconfirmed \
  terminal_audit_failure_after_a_failure_keeps_the_original_error \
  file_audit_is_recorded_before_the_guest_is_contacted \
  each_file_operation_records_started_then_one_terminal_outcome \
  file_audit_never_contains_the_path; do
  assert_contains scripts/verify-phase2-gate.sh "${test_name}"
  assert_contains docs/phase2-exit-gate.md "${test_name}"
done

for issue in '#14' '#15' '#16' '#17' '#18' '#77'; do
  assert_contains docs/phase2-exit-gate.md "${issue}"
done

printf 'Phase 2 exit gate contract passed\n'
