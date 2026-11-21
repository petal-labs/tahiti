#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'failure and recovery contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local file="$1"
  local pattern="$2"

  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

readonly REGISTRY=security/recovery.json
readonly CI=.github/workflows/ci.yml
readonly RUNBOOK=docs/recovery.md
readonly ADR=docs/adr/046-failure-and-disaster-recovery.md

for file in \
  crates/tahiti-recovery/Cargo.toml \
  crates/tahiti-recovery/src/main.rs \
  crates/tahiti-recovery/tests/recovery_suite.rs \
  "${REGISTRY}" \
  "${RUNBOOK}" \
  "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Every fault in scope has one registered, enabled scenario with a stable ID
# and a runbook entry.
while read -r id area; do
  assert_contains "${REGISTRY}" "\"id\": \"${id}\", \"category\": \"${area}\", \"enabled\": true"
  assert_contains "${RUNBOOK}" "| \`${id}\` |"
done <<'FAULTS'
FAULT-NODE-001 node-loss
FAULT-MANAGER-001 manager-crash
FAULT-BROKER-001 broker-outage
FAULT-KEY-001 key-manager-outage
FAULT-STORAGE-001 storage-outage
FAULT-AUDIT-001 audit-outage
FAULT-LEASE-001 lease-expiry
FAULT-REVOKE-001 revocation
FAULT-SIDEFX-001 interrupted-side-effect
FAULT-STATE-001 state-store-outage
FAULT-AUDIT-002 external-audit-outage
FAULT-KEY-002 key-vault-outage
FAULT-ARTIFACT-001 artifact-store-outage
FAULT-GITHUB-001 github-outage
FAULT-CORTEX-001 cortex-outage
FAULT-TELEMETRY-001 telemetry-outage
FAULT-REGISTRY-001 registry-outage
FAULT-STORAGE-002 azure-disk-outage
FAULT-STORAGE-003 workspace-mount-outage
FAULTS

if grep -Fq '"enabled": false' "${ROOT_DIR}/${REGISTRY}"; then
  fail 'a fault scenario is disabled'
fi
[[ "$(grep -c '"id": "FAULT-' "${ROOT_DIR}/${REGISTRY}")" -eq 19 ]] ||
  fail 'the registry must list exactly the nineteen documented faults'

# The operator runbook states the derived recovery point and time.
assert_contains "${RUNBOOK}" '## Recovery point and recovery time'
assert_contains "${RUNBOOK}" 'RTO ≤ remaining lease time + reconcile interval × attempts + driver delete time'
assert_contains "${RUNBOOK}" 'MAX_RECONCILE_ATTEMPTS'
assert_contains "${RUNBOOK}" '## When cleanup is exhausted'

# A sandbox awaiting cleanup can never be leased again before it is reaped.
assert_contains crates/tahiti-manager/src/manager.rs 'let awaiting_cleanup ='
assert_contains crates/tahiti-manager/tests/reconciliation.rs \
  'fn a_sandbox_awaiting_cleanup_cannot_be_reacquired_until_it_is_reaped'
assert_contains docs/manager-state.md 'only after reconciliation has reaped it'

grep -A1 -F 'name: Run failure and recovery suite' "${ROOT_DIR}/${CI}" |
  grep -Fq 'cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json' ||
  fail 'CI does not run the recovery suite'
assert_contains "${CI}" './tests/recovery_contract.sh'

if grep -R -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' \
  "${ROOT_DIR}/crates/tahiti-recovery/src"; then
  fail 'recovery code writes to the logs'
fi

assert_contains "${ADR}" 'Status: Accepted'
assert_contains README.md './tests/recovery_contract.sh'
assert_contains README.md 'cargo run --quiet -p tahiti-recovery --bin recovery -- security/recovery.json'

printf 'failure and recovery contract passed\n'
