#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 5 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file scripts/verify-phase5-gate.sh
assert_file docs/phase5-exit-gate.md

assert_contains .github/workflows/ci.yml 'name: Phase 5 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase5_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase5-gate.sh'
assert_contains README.md './scripts/verify-phase5-gate.sh'

# Exact selection prevents a renamed or filtered-out security test from
# silently turning the gate green.
assert_contains scripts/verify-phase5-gate.sh 'test result: ok. 1 passed'

for test_name in \
  workspace_checksum_survives_pause_reclaim_and_fresh_lease_resume \
  workspace_cannot_attach_another_workspaces_volume_or_observe_its_data \
  pause_survives_restart_reclaims_compute_and_requires_fresh_resume_authorization \
  concurrent_resumes_produce_exactly_one_active_writer \
  disk_manifest_restores_expected_files_without_secret_state \
  tampered_cross_workspace_and_stale_manifests_fail_before_attach \
  clean_file_publishes_once_with_checksum_provenance_and_audit \
  links_malware_oversize_and_cross_workspace_access_remain_quarantined_or_blocked \
  source_replacement_and_concurrent_retries_cannot_change_published_bytes \
  cancellation_expiry_and_dependency_failures_never_publish_and_retain_quarantine; do
  assert_contains scripts/verify-phase5-gate.sh "${test_name}"
  assert_contains docs/phase5-exit-gate.md "${test_name}"
done

for issue in '#32' '#33' '#34' '#35'; do
  assert_contains docs/phase5-exit-gate.md "${issue}"
done

printf 'Phase 5 exit gate contract passed\n'
