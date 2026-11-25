#!/usr/bin/env bash
# Phase 6 exit gate. Runs the authenticated real-Chromium session, workspace
# profile isolation, measured overhead, and selected security-negative and
# fault tests for issues #37 through #42. Requires TAHITI_CHROMIUM.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 6 exit gate failed: %s\n' "$1" >&2
  exit 1
}

[[ -n "${TAHITI_CHROMIUM:-}" && -x "${TAHITI_CHROMIUM}" ]] ||
  fail 'TAHITI_CHROMIUM must name an executable Chromium; the live half is never skipped'
# A missing browser fails the live tests instead of skipping them.
export TAHITI_REQUIRE_CHROMIUM=1

# Runs one exact browser test and fails unless it ran and passed.
run_exact() {
  local target="$1" name="$2" output
  if ! output="$(cargo test --quiet -p tahiti-browser --features test-fixtures \
    --test "${target}" "${name}" -- --exact --nocapture 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
  grep -F 'phase6-overhead' <<<"${output}" || true
}

# End to end: one authenticated session through autofill, typed actions,
# takeover, and download quarantine, with no cookie, credential, CDP channel,
# or egress bypass reaching agent-visible output.
run_exact phase6_live real_chromium_authenticated_session_exposes_no_cookie_or_cdp_and_hands_over_safely
run_exact phase6_live real_chromium_workspace_profiles_are_independent

# Cookie, token, or credential exposure.
run_exact accessibility_snapshot passwords_tokens_cookies_hidden_fields_and_urls_never_appear
run_exact autofill_live real_chromium_signs_in_with_a_broker_held_secret_that_never_surfaces
run_exact autofill_live real_chromium_never_types_a_secret_where_focus_was_moved
run_exact browser_autofill lease_revocation_credential_and_audit_failures_fail_closed

# Raw CDP or JavaScript access.
run_exact browser_broker launch_exposes_no_cdp_port_inherited_environment_or_shared_profile
run_exact browser_broker typed_api_rejects_cdp_identity_paths_unknown_fields_and_oversized_input
run_exact chromium_live real_chromium_process_has_no_listening_socket_inherited_env_or_survivors
run_exact browser_actions action_schema_rejects_unsafe_urls_scripts_raw_cdp_and_oversized_input

# Egress bypass.
run_exact browser_actions egress_routes_follow_the_lease_on_every_action
run_exact browser_actions egress_audit_browser_and_cancellation_failures_fail_closed
run_exact navigation_live real_chromium_denies_cross_origin_private_disallowed_and_popup_escapes

# Stale control.
run_exact browser_takeover agent_commands_racing_a_takeover_never_run_under_user_control
run_exact browser_actions stale_wrong_role_foreign_and_unleased_element_actions_are_denied
run_exact browser_takeover an_unrenewed_control_lease_expires_back_to_the_agent
run_exact browser_autofill a_takeover_between_approval_and_fill_cancels_the_fill

# Unsafe download publication.
run_exact browser_downloads malware_stays_quarantined_and_is_never_published
run_exact browser_downloads oversized_unapproved_and_interrupted_downloads_are_blocked_without_residue
run_exact browser_downloads a_symlinked_download_is_refused_by_the_descriptor_relative_publisher
run_exact downloads_live real_chromium_blocks_downloads_from_unapproved_origins
run_exact downloads_live real_chromium_cancels_oversized_downloads_while_the_broker_is_idle

# Profile isolation boundary.
run_exact browser_broker unencrypted_abandoned_or_relabelled_profiles_never_launch

# Measured overhead with loose regression ceilings; prints phase6-overhead lines.
run_exact phase6_live real_chromium_browser_overhead_is_measured_and_bounded

# The production-runtime benchmark (#108) never measures a substitute: it
# refuses any runtime but Kata, any storage but the attested kind, and a
# silent fallback to another filesystem.
run_exact profile_storage_live the_benchmark_runs_only_on_kata_with_the_attested_storage
run_exact profile_storage_live the_benchmark_refuses_any_runtime_but_kata
run_exact profile_storage_live the_benchmark_refuses_any_storage_but_the_production_class
run_exact profile_storage_live the_benchmark_never_falls_back_to_another_filesystem
run_exact profile_storage_live the_benchmark_refuses_a_missing_or_malformed_attestation

printf 'Phase 6 exit gate passed\n'
