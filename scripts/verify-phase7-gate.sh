#!/usr/bin/env bash
# Phase 7 exit gate. Runs the end-to-end PetalFlow workflow and selected
# security-negative and fault tests for issues #44 through #49: generated
# clients, lifecycle nodes, governed computer tools, durable resume, the
# Cortex namespace broker, and telemetry correlation.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 7 exit gate failed: %s\n' "$1" >&2
  exit 1
}

# Runs one exact Rust integration test and fails unless it ran and passed.
run_exact() {
  local package="$1" target="$2" name="$3" output
  if ! output="$(cargo test --quiet -p "${package}" --test "${target}" "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

# Runs one exact Rust unit test in a crate's library.
run_lib_exact() {
  local package="$1" name="$2" output
  if ! output="$(cargo test --quiet -p "${package}" --lib "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

# Runs one exact Go test with the race detector and fails unless exactly
# that top-level test ran and passed.
run_go_exact() {
  local module="$1" package="$2" name="$3" output
  if ! output="$(cd "${module}" && go test -race -count=1 -run "^${name}\$" -v "${package}" 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  [[ "$(grep -c "^=== RUN   ${name}\$" <<<"${output}")" == 1 ]] || fail "${name} did not run exactly once"
  grep -Fq -- "--- PASS: ${name} " <<<"${output}" || fail "${name} did not pass"
}

readonly PETALFLOW=integrations/petalflow

# End-to-end workflow: generated client, governed adapters, crash and
# resume, one writer, durable workspace, cleanup, and correlated telemetry.
run_go_exact "${PETALFLOW}" ./gate/ TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry
run_go_exact "${PETALFLOW}" ./computer/ TestAnAgentRunExecutesAndWritesThroughPolicyAndTheClient

# Both generated clients pass the shared golden exchanges.
run_exact tahiti-client conformance rust_client_passes_the_shared_golden_exchanges
run_go_exact protocol/go ./client/ TestGoClientPassesTheSharedGoldenExchanges

# Lifecycle control by the LLM.
run_go_exact "${PETALFLOW}" . TestLifecycleNodesAreNotAgentTools
run_go_exact "${PETALFLOW}" . TestModelOutputCannotReshapeTheSandbox

# Tenant spoofing.
run_exact tahiti-protocol protocol_contract tenant_identity_cannot_be_asserted_by_request
run_go_exact "${PETALFLOW}" ./computer/ TestTenantSpoofingAndScopeInjectionAreRefused
run_exact tahiti-broker authorization cross_tenant_and_confused_deputy_attempts_are_denied
run_exact tahiti-memory namespace_broker payload_supplied_namespace_identity_and_credentials_are_refused

# Overlapping writers and crash recovery.
run_go_exact "${PETALFLOW}" . TestAResumedRunGetsANewLeaseAndTheOldWorkerIsFencedOut
run_go_exact "${PETALFLOW}" . TestAnExpiredLeaseCannotActAfterAWorkerCrash
run_go_exact "${PETALFLOW}" . TestConcurrentResumesProduceOneWriter
run_go_exact "${PETALFLOW}" . TestASupersededWorkerCannotOverwriteTheResumedRunsCheckpoint
run_go_exact "${PETALFLOW}" . TestEveryGenerationWritesThroughAStoreFencedToIt
run_go_exact "${PETALFLOW}" . TestASupersededWorkerCannotClaim
run_go_exact "${PETALFLOW}" ./computer/ TestAReplayedApprovalForOtherArgumentsNeverReachesTheGuest

# Cleanup on every terminal path.
run_go_exact "${PETALFLOW}" . TestEveryTerminalPathReleasesTheClaim
run_go_exact "${PETALFLOW}" . TestACrashedRunIsReleasedBySweepOrResume

# Namespace isolation.
run_exact tahiti-memory namespace_broker an_authorized_run_reads_and_writes_only_its_namespace
run_exact tahiti-memory namespace_broker cross_namespace_cross_tenant_and_stale_lease_access_is_rejected_at_the_broker

# Mediated internet and credentials, and credential leakage.
run_exact tahiti-broker phase4_gate authenticated_approved_connector_action_is_brokered_end_to_end
run_exact tahiti-broker oauth_execution guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token
run_exact tahiti-egress egress_proxy valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded
run_exact tahiti-egress egress_proxy cross_workspace_and_stale_leases_are_rejected
run_exact tahiti-egress egress_http hop_by_hop_and_proxy_credentials_never_reach_the_upstream
run_exact tahiti-memory namespace_broker cortex_credentials_and_internals_never_leave_the_broker
run_go_exact "${PETALFLOW}" ./telemetry/ TestEventsMapToTheClosedV1SchemaWithKeyedReferences
run_go_exact "${PETALFLOW}" ./telemetry/ TestFailuresAndDenialsAreObservableAndFreeTextIsDropped

# Audit and telemetry correlation.
run_go_exact "${PETALFLOW}" ./telemetry/ TestARunProducesOneCorrelatedTraceAcrossSandboxCommandAndPolicy
run_go_exact "${PETALFLOW}" ./telemetry/ TestDenialsAndFailuresStayObservableWithoutGuestLogs
run_go_exact "${PETALFLOW}" ./telemetry/ TestReferencesMatchTheSharedCrossLanguageVectors
run_exact tahiti-telemetry telemetry_schema references_match_the_shared_cross_language_vectors
run_exact tahiti-telemetry telemetry_schema telemetry_follows_the_authoritative_audit_and_never_blocks_it
run_lib_exact tahiti-broker telemetry::tests::broker_decisions_map_to_redacted_correlated_telemetry
run_lib_exact tahiti-memory telemetry::tests::memory_decisions_map_to_redacted_correlated_telemetry
run_lib_exact tahiti-browser telemetry::tests::a_published_download_correlates_with_its_artifact_and_leaks_nothing
run_lib_exact tahiti-artifacts telemetry::tests::artifact_references_use_the_shared_workspace_scope

printf 'Phase 7 exit gate passed\n'
