#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'phase 0 gate contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  local file="$1"
  local pattern="$2"
  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

assert_file phase0/evidence.json
assert_file docs/phase0-exit-gate.md
assert_file crates/tahiti-phase0-gate/Cargo.toml
assert_file crates/tahiti-phase0-gate/tests/gate_integration.rs

for item in TH-00.1 TH-00.2 TH-00.3 TH-00.4 TH-00.5; do
  assert_contains phase0/evidence.json "\"id\": \"${item}\""
done

assert_contains .github/workflows/ci.yml 'name: Phase 0 exit gate'
# The literal GitHub expressions must not be expanded by this shell.
# shellcheck disable=SC2016
assert_contains .github/workflows/ci.yml 'if: ${{ always() }}'
# shellcheck disable=SC2016
assert_contains .github/workflows/ci.yml "needs.threat-probes.result == 'success'"
assert_contains .github/workflows/ci.yml 'phase0/evidence.json .'
assert_contains crates/tahiti-phase0-gate/tests/gate_integration.rs 'fails_when_evidence_is_missing'
assert_contains crates/tahiti-phase0-gate/tests/gate_integration.rs 'fails_when_required_probe_is_skipped'
assert_contains crates/tahiti-phase0-gate/tests/gate_integration.rs 'fails_when_runtime_silently_downgrades'

printf 'phase 0 gate contract passed\n'
