#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly WORKFLOW_FILE="${ROOT_DIR}/.github/workflows/ci.yml"

fail() {
  printf 'repository policy contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  local file="$1"
  local pattern="$2"

  grep -Eq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not match ${pattern}"
}

assert_file deny.toml
assert_file docs/adr/010-supply-chain-policy.md
assert_file scripts/check-unsafe.sh
assert_file scripts/test-security-gates.sh
assert_file tests/fixtures/vulnerable/Cargo.toml
assert_file tests/fixtures/vulnerable/Cargo.lock

assert_contains .github/workflows/ci.yml 'name: Format$'
assert_contains .github/workflows/ci.yml 'name: Clippy$'
assert_contains .github/workflows/ci.yml 'name: Unit tests$'
assert_contains .github/workflows/ci.yml 'name: Build$'
assert_contains .github/workflows/ci.yml 'name: Unsafe code policy$'
assert_contains .github/workflows/ci.yml 'name: Dependency policy$'
assert_contains .github/workflows/ci.yml 'actions/cache@[0-9a-f]{40}'
assert_contains .github/workflows/ci.yml "hashFiles\('rust-toolchain.toml', 'Cargo.lock'\)"
assert_contains .github/workflows/ci.yml 'cargo deny --offline --locked --all-features check advisories bans licenses sources'
assert_contains .github/workflows/ci.yml './scripts/check-unsafe.sh'
assert_contains .github/workflows/ci.yml './scripts/test-security-gates.sh'
assert_contains README.md 'cargo deny --offline --locked --all-features check advisories bans licenses sources'

if grep -Eq 'printenv|(^|[[:space:]])env([[:space:]]|$)|set[[:space:]]+-x|toJSON|secrets\.' \
  "${WORKFLOW_FILE}"; then
  fail 'workflow can dump environments or secrets'
fi

# ADR-010: the only uploaded artifact is the supply-chain evidence, written by
# scripts/supply-chain-evidence.sh outside the checkout.
[[ "$(grep -c 'uses: actions/upload-artifact@' "${WORKFLOW_FILE}")" == 1 ]] ||
  fail 'workflow uploads an artifact other than the supply-chain evidence'
grep -A4 'uses: actions/upload-artifact@[0-9a-f]\{40\}' "${WORKFLOW_FILE}" |
  grep -Fq 'path: ${{ runner.temp }}/supply-chain-evidence' ||
  fail 'the uploaded artifact is not the supply-chain evidence'

# Workflow permissions stay read-only; only the main-branch attestation job
# may mint OIDC tokens or write attestations.
assert_contains .github/workflows/ci.yml '^permissions:$'
grep -A1 '^permissions:$' "${WORKFLOW_FILE}" | grep -Fq '  contents: read' ||
  fail 'workflow permissions are not read-only'
writers="$(awk '/^  [a-z0-9-]+:$/ { job = $1 } /: write$/ { print job }' "${WORKFLOW_FILE}" | sort -u)"
[[ -z "${writers}" || "${writers}" == 'supply-chain-attestation:' ]] ||
  fail "jobs other than supply-chain-attestation request write permissions: ${writers}"
grep -A2 '^  supply-chain-attestation:$' "${WORKFLOW_FILE}" |
  grep -Fq "if: github.event_name == 'push' && github.ref == 'refs/heads/main'" ||
  fail 'the attestation job can run outside main-branch pushes'

printf 'repository policy contract passed\n'
