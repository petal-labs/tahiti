#!/usr/bin/env bash
# Phase 4 exit gate. Runs the complete trusted broker flow and the selected
# security-negative and dependency-fault tests for issues #26 through #30.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 4 exit gate failed: %s\n' "$1" >&2
  exit 1
}

# Runs one exact integration test and fails unless it ran and passed.
run_exact() {
  local target="$1" name="$2" output
  if ! output="$(cargo test --quiet -p tahiti-broker --test "${target}" "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

# Complete identity -> lease -> policy -> approval -> token -> connector flow.
run_exact phase4_gate authenticated_approved_connector_action_is_brokered_end_to_end

# Credentials remain opaque and tokens remain broker-only.
run_exact oauth_execution guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token
run_exact oauth_execution token_expiry_lifetime_and_refresh_failure_are_explicit_and_never_call_connector

# Identity, lease, connection, action, resource, and destination are exact.
run_exact authorization cross_tenant_and_confused_deputy_attempts_are_denied
run_exact authorization expired_identity_and_stale_lease_are_denied
run_exact authorization wrong_connector_and_out_of_scope_values_are_denied

# Approval arguments/body/destination are exact and grants cannot be replayed.
run_exact approval_grants canonical_argument_order_matches_but_changed_arguments_body_and_destination_are_denied
run_exact approval_grants expiry_replay_and_reopen_cannot_restore_a_consumed_use
run_exact approval_grants concurrent_ledgers_sharing_a_store_have_exactly_one_winner

# Revocation is immediate and durable, including across token resolution.
run_exact revocation connector_revocation_denies_the_next_action_and_survives_restart
run_exact revocation revoked_grant_is_denied_before_consumption_and_cannot_be_replayed
run_exact revocation revocation_during_token_resolution_blocks_a_cached_token_before_dispatch

# Every dependency uncertainty fails closed with explicit retry semantics.
run_exact authorization audit_failure_fails_closed_for_allow_and_deny
run_exact authorization policy_outage_is_audited_and_explicitly_safe_to_retry
run_exact approval_grants persistence_and_audit_uncertainty_fail_closed_without_an_executable_approval
run_exact oauth_execution connector_retry_and_partial_failure_outcomes_are_explicit_without_automatic_retry
run_exact revocation transient_revocation_outage_does_not_consume_the_grant_and_is_safe_to_retry
run_exact revocation revocation_dependency_outage_is_retry_safe_and_never_resolves_credentials
run_exact revocation audit_outage_during_a_clean_check_fails_closed_before_token_resolution

printf 'Phase 4 exit gate passed\n'
