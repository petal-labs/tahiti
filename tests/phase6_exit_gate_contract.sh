#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 6 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file scripts/verify-phase6-gate.sh
assert_file docs/phase6-exit-gate.md
assert_file crates/tahiti-browser/tests/phase6_live.rs

assert_contains .github/workflows/ci.yml 'name: Phase 6 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase6_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase6-gate.sh'
assert_contains README.md './scripts/verify-phase6-gate.sh'

# Exact selection prevents a renamed or filtered-out security test from
# silently turning the gate green, and the live half may never be skipped.
assert_contains scripts/verify-phase6-gate.sh 'test result: ok. 1 passed'
assert_contains scripts/verify-phase6-gate.sh 'TAHITI_REQUIRE_CHROMIUM=1'
assert_contains scripts/verify-phase6-gate.sh 'phase6-overhead'

for test_name in \
  real_chromium_authenticated_session_exposes_no_cookie_or_cdp_and_hands_over_safely \
  real_chromium_workspace_profiles_are_independent \
  real_chromium_browser_overhead_is_measured_and_bounded \
  launch_exposes_no_cdp_port_inherited_environment_or_shared_profile \
  typed_api_rejects_cdp_identity_paths_unknown_fields_and_oversized_input \
  real_chromium_process_has_no_listening_socket_inherited_env_or_survivors \
  passwords_tokens_cookies_hidden_fields_and_urls_never_appear \
  real_chromium_signs_in_with_a_broker_held_secret_that_never_surfaces \
  real_chromium_never_types_a_secret_where_focus_was_moved \
  lease_revocation_credential_and_audit_failures_fail_closed \
  action_schema_rejects_unsafe_urls_scripts_raw_cdp_and_oversized_input \
  egress_routes_follow_the_lease_on_every_action \
  egress_audit_browser_and_cancellation_failures_fail_closed \
  real_chromium_denies_cross_origin_private_disallowed_and_popup_escapes \
  agent_commands_racing_a_takeover_never_run_under_user_control \
  stale_wrong_role_foreign_and_unleased_element_actions_are_denied \
  an_unrenewed_control_lease_expires_back_to_the_agent \
  a_takeover_between_approval_and_fill_cancels_the_fill \
  malware_stays_quarantined_and_is_never_published \
  oversized_unapproved_and_interrupted_downloads_are_blocked_without_residue \
  a_symlinked_download_is_refused_by_the_descriptor_relative_publisher \
  real_chromium_blocks_downloads_from_unapproved_origins \
  real_chromium_cancels_oversized_downloads_while_the_broker_is_idle \
  unencrypted_abandoned_or_relabelled_profiles_never_launch; do
  assert_contains scripts/verify-phase6-gate.sh "${test_name}"
  assert_contains docs/phase6-exit-gate.md "${test_name}"
done

# The production-runtime benchmark (#108): the encrypted profile volume
# against tmpfs on Kata. It refuses a substitute before creating anything.
assert_file crates/tahiti-browser/tests/profile_storage_live.rs
assert_file crates/tahiti-browser/tests/support/overhead.rs
assert_file scripts/benchmark-profile-storage.sh
assert_file deploy/images/bench-profile/Containerfile
# shellcheck disable=SC2016 # the variable reference is literal script text
assert_contains scripts/benchmark-profile-storage.sh 'kubectl config view --raw --minify --context "${CONTEXT}"'
assert_contains scripts/benchmark-profile-storage.sh 'the image must be pinned by digest'
assert_contains scripts/benchmark-profile-storage.sh 'the image was not built from this commit'
for test_name in \
  the_benchmark_runs_only_on_kata_with_the_attested_storage \
  the_benchmark_refuses_any_runtime_but_kata \
  the_benchmark_refuses_any_storage_but_the_production_class \
  the_benchmark_never_falls_back_to_another_filesystem \
  the_benchmark_refuses_a_missing_or_malformed_attestation; do
  assert_contains scripts/verify-phase6-gate.sh "${test_name}"
done
"${ROOT_DIR}/tests/profile_storage_refusal_fixture.sh" >/dev/null ||
  fail 'the profile storage benchmark ran on a substituted runtime or storage'

for issue in '#37' '#38' '#39' '#40' '#41' '#42'; do
  assert_contains docs/phase6-exit-gate.md "${issue}"
done

for metric in cold_start bare_launch warm_start snapshot action idle_rss idle_pss login_retention profile_growth; do
  assert_contains docs/phase6-exit-gate.md "${metric}"
done

printf 'Phase 6 exit gate contract passed\n'
