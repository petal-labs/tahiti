#!/usr/bin/env bash
# Phase 5 exit gate. Runs the durable workspace lifecycle and selected
# security-negative and dependency-fault tests for issues #32 through #35.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 5 exit gate failed: %s\n' "$1" >&2
  exit 1
}

# Runs one exact integration test and fails unless it ran and passed.
run_exact() {
  local package="$1" target="$2" name="$3" output
  if ! output="$(cargo test --quiet -p "${package}" --test "${target}" "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

# Durable bytes survive compute reclamation and require a fresh lease.
run_exact tahiti-workspace pause_resume workspace_checksum_survives_pause_reclaim_and_fresh_lease_resume

# Volume ownership and resume serialization prevent cross-workspace or
# overlapping writers.
run_exact tahiti-workspace workspace_volumes workspace_cannot_attach_another_workspaces_volume_or_observe_its_data
run_exact tahiti-manager pause_resume pause_survives_restart_reclaims_compute_and_requires_fresh_resume_authorization
run_exact tahiti-manager pause_resume concurrent_resumes_produce_exactly_one_active_writer

# Disk-only manifests reconstruct expected bytes without restoring credentials,
# and all integrity or scope substitutions fail before attachment.
run_exact tahiti-workspace snapshot_manifest disk_manifest_restores_expected_files_without_secret_state
run_exact tahiti-workspace snapshot_manifest tampered_cross_workspace_and_stale_manifests_fail_before_attach

# Only immutable, scanned quarantine bytes may cross the artifact boundary.
run_exact tahiti-artifacts artifact_publish clean_file_publishes_once_with_checksum_provenance_and_audit
run_exact tahiti-artifacts artifact_publish links_malware_oversize_and_cross_workspace_access_remain_quarantined_or_blocked
run_exact tahiti-artifacts artifact_publish source_replacement_and_concurrent_retries_cannot_change_published_bytes
run_exact tahiti-artifacts artifact_publish cancellation_expiry_and_dependency_failures_never_publish_and_retain_quarantine

printf 'Phase 5 exit gate passed\n'
