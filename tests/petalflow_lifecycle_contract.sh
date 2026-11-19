#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly MODULE="integrations/petalflow"

fail() {
  printf 'PetalFlow lifecycle contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in lifecycle.go nodes.go guard.go register.go binding.go session.go lifecycle_test.go resume_test.go \
  client_test.go go.mod go.sum; do
  [[ -f "${ROOT_DIR}/${MODULE}/${file}" ]] || fail "missing ${MODULE}/${file}"
done
[[ -f "${ROOT_DIR}/docs/adr/039-petalflow-lifecycle-nodes.md" ]] || fail 'missing ADR-039'
[[ -f "${ROOT_DIR}/docs/adr/041-lease-fenced-durable-resume.md" ]] || fail 'missing ADR-041'

# Lifecycle nodes are graph control nodes, never agent tools.
assert_contains "${MODULE}/register.go" 'Category:    "control"'
if grep -Eq 'IsTool:[[:space:]]+true' "${ROOT_DIR}/${MODULE}/register.go"; then
  fail 'a lifecycle node is registered as an agent tool'
fi
# Nothing in the lifecycle selects a runtime, changes policy, or names a tenant.
if grep -Eiq '"(runtime_?class|policy|privileged|tenant_?id)"' \
  "${ROOT_DIR}/${MODULE}/lifecycle.go" "${ROOT_DIR}/${MODULE}/nodes.go"; then
  fail 'a lifecycle node accepts runtime, policy, privilege, or tenant input'
fi
# The Tahiti client comes from this repository, and PetalFlow is pinned.
assert_contains "${MODULE}/go.mod" 'replace github.com/petal-labs/tahiti/protocol/go => ../../protocol/go'
assert_contains "${MODULE}/go.mod" 'github.com/petal-labs/petalflow v1.1.0'
assert_contains protocol/openapi.yaml 'operationId: releaseSandbox'
# Resume is fenced: each generation claims under its own key, takes the run
# by compare-and-swap, and never keeps a lease in the envelope.
assert_contains "${MODULE}/lifecycle.go" 'func ClaimKey(runID, acquireNodeID string, generation uint64) string'
assert_contains "${MODULE}/binding.go" 'Swap(ctx context.Context, previous, next Binding) error'
assert_contains "${MODULE}/guard.go" 'ErrResumeConflict'
if grep -Eq 'SetVar\([^)]*[Ll]ease' "${ROOT_DIR}/${MODULE}/nodes.go"; then
  fail 'a lifecycle node puts a lease in the envelope'
fi

for test_name in \
  TestAGuardedRunClaimsAndReleasesWithCorrelatedEvents \
  TestEveryTerminalPathReleasesTheClaim \
  TestAFailedAcquireThatClaimedIsStillReleased \
  TestRetriesAndRerunsReuseOneClaim \
  TestACrashedRunIsReleasedBySweepOrResume \
  TestModelOutputCannotReshapeTheSandbox \
  TestLifecycleNodesAreNotAgentTools \
  TestDefinitionsAreClosedAndChecked \
  TestTheGeneratedClientDrivesTheLifecycleThroughAFailedRun \
  TestAResumedRunGetsANewLeaseAndTheOldWorkerIsFencedOut \
  TestAnExpiredLeaseCannotActAfterAWorkerCrash \
  TestConcurrentResumesProduceOneWriter \
  TestRepeatedResumeIsIdempotent \
  TestResumeReconcilesClaimsItCouldNotRelease \
  TestResumeClaimsOnlyWhatTheRunStillHolds \
  TestASupersededWorkerCannotClaim \
  TestBindingsAreVersionedClosedAndBounded \
  TestLifecycleNodesNeedAGuardedRun; do
  grep -Fq "func ${test_name}(" "${ROOT_DIR}/${MODULE}/"*_test.go || fail "missing test ${test_name}"
done

assert_contains .github/workflows/ci.yml 'name: PetalFlow lifecycle'
assert_contains .github/workflows/ci.yml 'working-directory: integrations/petalflow'
assert_contains README.md './tests/petalflow_lifecycle_contract.sh'

printf 'PetalFlow lifecycle contract passed\n'
