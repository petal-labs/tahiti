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
grep -Fq 'name: Persistent manager state' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'manager state CI job is missing'
grep -Fq 'cargo test -p tahiti-manager --all-targets' \
  "${ROOT_DIR}/.github/workflows/ci.yml" || fail 'manager tests are missing from CI'

if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-manager/src"; then
  fail 'manager boundary emits potentially sensitive logs or traces'
fi

printf 'manager state contract passed\n'
