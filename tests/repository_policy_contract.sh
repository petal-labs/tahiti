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

if grep -Eq 'printenv|(^|[[:space:]])env([[:space:]]|$)|set[[:space:]]+-x|toJSON' "${WORKFLOW_FILE}"; then
  fail 'workflow can dump environments'
fi

# ADR-010: the only secret is the provenance signing key, read in exactly one
# step of the main-only provenance job.
job_of() {
  awk -v needle="$1" '/^  [a-z0-9-]+:$/ { job = $1 } index($0, needle) { print job }' "${WORKFLOW_FILE}" | sort -u
}
[[ "$(grep -c 'secrets\.' "${WORKFLOW_FILE}")" == 1 ]] ||
  fail 'workflow reads a secret other than the provenance signing key'
grep -Fq 'TAHITI_PROVENANCE_SIGNING_KEY: ${{ secrets.TAHITI_PROVENANCE_SIGNING_KEY }}' "${WORKFLOW_FILE}" ||
  fail 'the only secret must be TAHITI_PROVENANCE_SIGNING_KEY'
[[ "$(job_of 'secrets.')" == 'supply-chain-provenance:' ]] ||
  fail 'the signing key is read outside the provenance job'
grep -A2 '^  supply-chain-provenance:$' "${WORKFLOW_FILE}" |
  grep -Fq "if: github.event_name == 'push' && github.ref == 'refs/heads/main'" ||
  fail 'the provenance job can run outside main-branch pushes'

# The only uploaded artifacts are the supply-chain evidence and its signed
# provenance, written outside the checkout.
[[ "$(grep -c 'uses: actions/upload-artifact@' "${WORKFLOW_FILE}")" == 2 ]] ||
  fail 'workflow uploads an artifact other than the supply-chain evidence and provenance'
for artifact in supply-chain-evidence supply-chain-provenance; do
  grep -A4 'uses: actions/upload-artifact@[0-9a-f]\{40\}' "${WORKFLOW_FILE}" |
    grep -Fq "path: \${{ runner.temp }}/${artifact}" ||
    fail "the ${artifact} artifact is not uploaded from outside the checkout"
done

# Workflow permissions are read-only everywhere; no job requests a write.
assert_contains .github/workflows/ci.yml '^permissions:$'
grep -A1 '^permissions:$' "${WORKFLOW_FILE}" | grep -Fq '  contents: read' ||
  fail 'workflow permissions are not read-only'
if grep -Eq ':[[:space:]]+write$' "${WORKFLOW_FILE}"; then
  fail 'a job requests write permissions'
fi

printf 'repository policy contract passed\n'
