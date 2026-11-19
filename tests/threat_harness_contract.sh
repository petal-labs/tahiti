#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'threat harness contract failed: %s\n' "$1" >&2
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

assert_file crates/tahiti-threat-harness/Cargo.toml
assert_file security/probes.json
assert_file security/probes/detect-known-negative.sh
assert_file security/fixtures/known-negative.txt
assert_file docs/security/threat-probes.md
assert_file docs/adr/011-threat-probe-harness.md

assert_contains security/probes.json '"THREAT-KNOWN-NEGATIVE-001"'
assert_contains security/probes.json '"label": "container-vm"'
assert_contains .github/workflows/ci.yml 'name: Run threat probes (container-vm)'
assert_contains .github/workflows/ci.yml './tests/threat_harness_contract.sh'
assert_contains .github/workflows/ci.yml 'cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json'
assert_contains docs/security/threat-probes.md 'THREAT-KNOWN-NEGATIVE-001'

printf 'threat harness contract passed\n'
