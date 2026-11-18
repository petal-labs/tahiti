#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 4 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file scripts/verify-phase4-gate.sh
assert_file docs/phase4-exit-gate.md
assert_file crates/tahiti-broker/tests/phase4_gate.rs

assert_contains .github/workflows/ci.yml 'name: Phase 4 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase4_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase4-gate.sh'
assert_contains README.md './scripts/verify-phase4-gate.sh'

# Exact selection prevents a renamed or filtered-out security test from
# silently turning the gate green.
assert_contains scripts/verify-phase4-gate.sh 'test result: ok. 1 passed'

for test_name in \
  authenticated_approved_connector_action_is_brokered_end_to_end \
  guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token \
  cross_tenant_and_confused_deputy_attempts_are_denied \
  canonical_argument_order_matches_but_changed_arguments_body_and_destination_are_denied \
  expiry_replay_and_reopen_cannot_restore_a_consumed_use \
  connector_revocation_denies_the_next_action_and_survives_restart \
  transient_revocation_outage_does_not_consume_the_grant_and_is_safe_to_retry \
  audit_outage_during_a_clean_check_fails_closed_before_token_resolution; do
  assert_contains scripts/verify-phase4-gate.sh "${test_name}"
  assert_contains docs/phase4-exit-gate.md "${test_name}"
done

for issue in '#26' '#27' '#28' '#29' '#30'; do
  assert_contains docs/phase4-exit-gate.md "${issue}"
done

printf 'Phase 4 exit gate contract passed\n'
