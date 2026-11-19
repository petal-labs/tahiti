#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Phase 7 exit gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file scripts/verify-phase7-gate.sh
assert_file docs/phase7-exit-gate.md
assert_file integrations/petalflow/gate/phase7_gate_test.go
assert_file integrations/petalflow/runstore.go

assert_contains .github/workflows/ci.yml 'name: Phase 7 exit gate'
assert_contains .github/workflows/ci.yml './tests/phase7_exit_gate_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/verify-phase7-gate.sh'
assert_contains README.md './scripts/verify-phase7-gate.sh'
assert_contains README.md 'docs/phase7-exit-gate.md'

# Exact selection prevents a renamed or filtered-out security test from
# silently turning the gate green.
assert_contains scripts/verify-phase7-gate.sh 'test result: ok. 1 passed'
assert_contains scripts/verify-phase7-gate.sh '-run "^${name}\$"'
assert_contains scripts/verify-phase7-gate.sh 'did not run exactly once'

# The Guard fences every generation's checkpoint writes.
assert_contains integrations/petalflow/guard.go 'fenceRuns(&opts, g.Bindings, opts.RunID, 1)'
assert_contains integrations/petalflow/guard.go 'fenceRuns(&opts, g.Bindings, runID, binding.Generation)'

for test_name in \
  TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry \
  TestAnAgentRunExecutesAndWritesThroughPolicyAndTheClient \
  rust_client_passes_the_shared_golden_exchanges \
  TestGoClientPassesTheSharedGoldenExchanges \
  TestLifecycleNodesAreNotAgentTools \
  TestModelOutputCannotReshapeTheSandbox \
  tenant_identity_cannot_be_asserted_by_request \
  TestTenantSpoofingAndScopeInjectionAreRefused \
  cross_tenant_and_confused_deputy_attempts_are_denied \
  payload_supplied_namespace_identity_and_credentials_are_refused \
  TestAResumedRunGetsANewLeaseAndTheOldWorkerIsFencedOut \
  TestAnExpiredLeaseCannotActAfterAWorkerCrash \
  TestConcurrentResumesProduceOneWriter \
  TestASupersededWorkerCannotOverwriteTheResumedRunsCheckpoint \
  TestEveryGenerationWritesThroughAStoreFencedToIt \
  TestASupersededWorkerCannotClaim \
  TestAReplayedApprovalForOtherArgumentsNeverReachesTheGuest \
  TestEveryTerminalPathReleasesTheClaim \
  TestACrashedRunIsReleasedBySweepOrResume \
  an_authorized_run_reads_and_writes_only_its_namespace \
  cross_namespace_cross_tenant_and_stale_lease_access_is_rejected_at_the_broker \
  authenticated_approved_connector_action_is_brokered_end_to_end \
  guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token \
  valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded \
  cross_workspace_and_stale_leases_are_rejected \
  hop_by_hop_and_proxy_credentials_never_reach_the_upstream \
  cortex_credentials_and_internals_never_leave_the_broker \
  TestEventsMapToTheClosedV1SchemaWithKeyedReferences \
  TestFailuresAndDenialsAreObservableAndFreeTextIsDropped \
  TestARunProducesOneCorrelatedTraceAcrossSandboxCommandAndPolicy \
  TestDenialsAndFailuresStayObservableWithoutGuestLogs \
  TestReferencesMatchTheSharedCrossLanguageVectors \
  references_match_the_shared_cross_language_vectors \
  telemetry_follows_the_authoritative_audit_and_never_blocks_it \
  broker_decisions_map_to_redacted_correlated_telemetry \
  memory_decisions_map_to_redacted_correlated_telemetry \
  a_published_download_correlates_with_its_artifact_and_leaks_nothing \
  artifact_references_use_the_shared_workspace_scope; do
  assert_contains scripts/verify-phase7-gate.sh "${test_name}"
  assert_contains docs/phase7-exit-gate.md "${test_name}"
done

for issue in '#44' '#45' '#46' '#47' '#48' '#49'; do
  assert_contains docs/phase7-exit-gate.md "${issue}"
done

printf 'Phase 7 exit gate contract passed\n'
