#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly PACKAGE="integrations/petalflow/computer"

fail() {
  printf 'PetalFlow computer tool contract failed: %s\n' "$1" >&2
  exit 1
}

for file in computer.go config.go inputs.go approvals.go actions.go computer_test.go e2e_test.go; do
  [[ -f "${ROOT_DIR}/${PACKAGE}/${file}" ]] || fail "missing ${PACKAGE}/${file}"
done
[[ -f "${ROOT_DIR}/docs/adr/040-governed-computer-tools.md" ]] || fail 'missing ADR-040'

# The adapter reaches Tahiti only through the validating protocol client.
for source in "${ROOT_DIR}/${PACKAGE}"/*.go; do
  [[ "${source}" == *_test.go ]] && continue
  if grep -Eq '"net/http"|"net"|"os/exec"' "${source}"; then
    fail "$(basename "${source}") bypasses the Tahiti client"
  fi
done
grep -Fq 'var _ Files = (*tahiti.Client)(nil)' "${ROOT_DIR}/${PACKAGE}/computer.go" ||
  fail 'the computer tool is not bound to the Tahiti client'
# Policy fails closed, and approvals are claimed from the store that recorded
# what the operator approved, only through a grant bound to this invocation.
grep -Fq 'CodePolicyUnavailable' "${ROOT_DIR}/${PACKAGE}/computer.go" ||
  fail 'a missing policy evaluator does not fail closed'
grep -Fq 't.approvals.Claim(ctx, grant.ApprovalID, reference, audit.digest)' "${ROOT_DIR}/${PACKAGE}/computer.go" ||
  fail 'approvals are not claimed for the exact action and request'
grep -Fq 'lease, held := t.leases(ctx, t.config.SandboxID)' "${ROOT_DIR}/${PACKAGE}/computer.go" ||
  fail 'the computer tool does not act under the run lease'
grep -Fq 'tool.ApprovalGrantForInvocation(ctx, reference, audit.digest)' "${ROOT_DIR}/${PACKAGE}/computer.go" ||
  fail 'approval grants are not bound to the exact invocation'
grep -Fq 'store.Record(asked.ID, asked.Reference, asked.ArgumentsDigest)' "${ROOT_DIR}/${PACKAGE}/approvals.go" ||
  fail 'recorded approvals are not bound to their arguments digest'

for test_name in \
  TestAnAllowedCommandAndFileOperationCompleteThroughPolicy \
  TestDeniedCommandsNeverReachTahiti \
  TestApprovalsAreRecordedSingleUseAndBoundToTheirRequest \
  TestOnlyOperatorApprovedComputerRequestsAreRecorded \
  TestArgumentsAreRestrictedPerCommand \
  TestAnOperatorApprovalFlowsThroughPetalFlowExactlyOnce \
  TestAReplayedApprovalForOtherArgumentsNeverReachesTheGuest \
  TestWithoutTheRunsLeaseNothingReachesTahiti \
  TestAToolCallAfterReleaseHasNoLeaseAndNeverReachesTheGuest \
  TestTenantSpoofingAndScopeInjectionAreRefused \
  TestPathEscapeIsBlocked \
  TestBroadExecConfigurationIsRefused \
  TestTheManifestIsValidClassifiedAndLLMCallable \
  TestAnAgentRunExecutesAndWritesThroughPolicyAndTheClient \
  TestADeniedCommandNeverReachesTheGuestInARealRun; do
  grep -Fq "func ${test_name}(" "${ROOT_DIR}/${PACKAGE}/"*_test.go || fail "missing test ${test_name}"
done

grep -Fq './tests/petalflow_computer_contract.sh' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'the contract is missing from CI'
grep -Fq './tests/petalflow_computer_contract.sh' "${ROOT_DIR}/README.md" ||
  fail 'the contract is missing from the README'

printf 'PetalFlow computer tool contract passed\n'
