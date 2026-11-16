#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 1 exit gate contract failed: %s\n' "$1" >&2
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

assert_file scripts/verify-phase1-gate.sh
assert_file docs/phase1-exit-gate.md

assert_contains .github/workflows/ci.yml 'name: Phase 1 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase1_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase1-gate.sh'
assert_contains README.md './scripts/verify-phase1-gate.sh'

for test_name in \
  phase_one_gate_releases_and_reaps_after_manager_restart \
  destroy_checks_ownership_and_deletes_only_the_exact_resource \
  repeating_the_same_request_returns_the_same_lease \
  cross_workspace_and_stale_observations_cannot_delete \
  stale_lease_and_invalid_transition_are_rejected_without_mutation \
  image_text_cannot_inject_pod_fields \
  status_never_reports_ready_after_runtime_is_weakened \
  trait_exposes_only_lifecycle_operations; do
  assert_contains scripts/verify-phase1-gate.sh "${test_name}"
  assert_contains docs/phase1-exit-gate.md "${test_name}"
done

for issue in '#8' '#9' '#10' '#11' '#12'; do
  assert_contains docs/phase1-exit-gate.md "${issue}"
done

printf 'Phase 1 exit gate contract passed\n'
