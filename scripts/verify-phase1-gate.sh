#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

run_kubernetes_test() {
  cargo test -p tahiti-driver-k8s --lib "tests::$1" -- --exact
}

run_manager_test() {
  cargo test -p tahiti-manager --test "$1" "$2" -- --exact
}

run_kubernetes_test phase_one_gate_releases_and_reaps_after_manager_restart
run_kubernetes_test destroy_checks_ownership_and_deletes_only_the_exact_resource
run_manager_test idempotent_acquisition repeating_the_same_request_returns_the_same_lease

# Security-negative and fault cases required by GATE-1.
run_kubernetes_test cross_workspace_and_stale_observations_cannot_delete
run_manager_test lease_lifecycle stale_lease_and_invalid_transition_are_rejected_without_mutation
run_kubernetes_test vetted_template_is_hardened_owned_and_pinned_to_kata
run_kubernetes_test image_text_cannot_inject_pod_fields
run_kubernetes_test status_never_reports_ready_after_runtime_is_weakened

# The Phase 1 public driver boundary must expose lifecycle only: no guest
# shell, file, or network operations are admitted before Phase 2.
cargo test -p tahiti-driver --test lifecycle_contract \
  trait_exposes_only_lifecycle_operations -- --exact

printf 'Phase 1 exit gate passed\n'
