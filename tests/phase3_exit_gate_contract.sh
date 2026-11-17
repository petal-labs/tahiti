#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 3 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file scripts/verify-phase3-gate.sh
assert_file docs/phase3-exit-gate.md
assert_file tests/phase3_gate_fixture.sh
assert_file crates/tahiti-egress/examples/phase3_gate.rs

assert_contains .github/workflows/ci.yml 'name: Phase 3 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase3_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase3-gate.sh'
assert_contains README.md './scripts/verify-phase3-gate.sh'

# The gate fails closed when a selected test does not run, and runs both
# packet-layer fixtures.
assert_contains scripts/verify-phase3-gate.sh 'test result: ok. 1 passed'
assert_contains scripts/verify-phase3-gate.sh 'tests/network_baseline_fixture.sh'
assert_contains scripts/verify-phase3-gate.sh 'tests/phase3_gate_fixture.sh'

# The end-to-end fixture must prove its own sensitivity.
assert_contains tests/phase3_gate_fixture.sh 'the gate passed with an open direct path'
assert_contains tests/phase3_gate_fixture.sh 'authorized HTTPS succeeded without an audit record'

for check in authorized authorized_ipv6 direct_ipv4 direct_ipv6 unauthorized_destination \
  ip_literal rebinding private_resolution redirect_public redirect_private upgrade quota; do
  assert_contains crates/tahiti-egress/examples/phase3_gate.rs "\"${check}\""
  assert_contains docs/phase3-exit-gate.md "\`${check}\`"
done

for test_name in \
  dns_rebinding_cannot_turn_an_allowed_name_internal \
  any_unsafe_address_in_an_answer_denies_the_request \
  unsafe_redirects_are_replaced_and_never_reach_the_guest \
  nested_connect_upgrades_and_foreign_hosts_are_refused \
  parallel_streams_and_retries_cannot_exceed_the_caps \
  request_records_correlate_without_secrets \
  unrecorded_requests_are_never_forwarded \
  missing_unscoped_and_foreign_identities_are_rejected; do
  assert_contains scripts/verify-phase3-gate.sh "${test_name}"
  assert_contains docs/phase3-exit-gate.md "${test_name}"
done

for issue in '#20' '#21' '#22' '#23' '#24'; do
  assert_contains docs/phase3-exit-gate.md "${issue}"
done

printf 'Phase 3 exit gate contract passed\n'
