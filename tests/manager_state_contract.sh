#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'manager state contract failed: %s\n' "$1" >&2
  exit 1
}

for file in \
  crates/tahiti-manager/Cargo.toml \
  crates/tahiti-manager/src/manager.rs \
  crates/tahiti-manager/src/store.rs \
  crates/tahiti-manager/tests/idempotent_acquisition.rs \
  crates/tahiti-manager/tests/lease_lifecycle.rs \
  crates/tahiti-manager/tests/reconciliation.rs \
  crates/tahiti-manager/tests/restart_persistence.rs \
  crates/tahiti-manager/src/anchor.rs \
  crates/tahiti-manager/tests/state_fencing.rs \
  crates/tahiti-azure/tests/blob_state_anchor.rs \
  docs/adr/062-fenced-single-manager-state.md \
  docs/manager-state.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-manager/src/state.rs" ||
  fail 'persisted state schema is not closed'
grep -Fq 'Idempotency-Key' "${ROOT_DIR}/protocol/openapi.yaml" ||
  fail 'idempotency protocol header is missing'
grep -Fq 'MAX_RECONCILE_ATTEMPTS' \
  "${ROOT_DIR}/crates/tahiti-manager/src/state.rs" ||
  fail 'bounded reconciliation retries are missing'
grep -Fq 'cargo test --workspace --all-targets --all-features' \
  "${ROOT_DIR}/.github/workflows/ci.yml" || fail 'manager tests are missing from CI'

# One fenced manager (ADR-062): the state file is locked exclusively, and
# every commit moves a rollback anchor by compare-and-swap.
grep -Fq 'NonBlockingLockExclusive' "${ROOT_DIR}/crates/tahiti-manager/src/store.rs" ||
  fail 'the state file is not locked exclusively'
grep -Fq 'anchoring.record(next.generation, &encoded)' \
  "${ROOT_DIR}/crates/tahiti-manager/src/manager.rs" ||
  fail 'commits do not move the rollback anchor'
grep -Fq 'StateRolledBack' "${ROOT_DIR}/docs/manager-state.md" ||
  fail 'the rollback refusal is undocumented'
grep -Fq 'open_anchored' "${ROOT_DIR}/crates/tahiti/src/startup.rs" ||
  fail 'the service does not open anchored state'

if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-manager/src"; then
  fail 'manager boundary emits potentially sensitive logs or traces'
fi

printf 'manager state contract passed\n'
