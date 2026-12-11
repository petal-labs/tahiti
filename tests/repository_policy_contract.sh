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
assert_file SECURITY.md
assert_file docs/security.md
assert_file scripts/check-unsafe.sh
assert_file scripts/test-security-gates.sh
assert_file tests/fixtures/vulnerable/Cargo.toml
assert_file tests/fixtures/vulnerable/Cargo.lock

assert_contains .github/workflows/ci.yml 'name: Format$'
assert_contains .github/workflows/ci.yml 'name: Clippy$'
assert_contains .github/workflows/ci.yml 'name: Unit tests$'
assert_contains .github/workflows/ci.yml 'name: Unsafe code policy$'
assert_contains .github/workflows/ci.yml 'name: Dependency policy$'
assert_contains .github/workflows/ci.yml 'actions/cache@[0-9a-f]{40}'
assert_contains .github/workflows/ci.yml "hashFiles\('rust-toolchain.toml', 'Cargo.lock'\)"
assert_contains .github/workflows/ci.yml 'cargo deny --offline --locked --all-features check advisories bans licenses sources'
assert_contains .github/workflows/ci.yml './scripts/check-unsafe.sh'
assert_contains .github/workflows/ci.yml './scripts/test-security-gates.sh'
assert_contains docs/development.md 'cargo deny --offline --locked --all-features check advisories bans licenses sources'

if grep -Eq 'printenv|(^|[[:space:]])env([[:space:]]|$)|set[[:space:]]+-x|toJSON' "${WORKFLOW_FILE}"; then
  fail 'workflow can dump environments'
fi

# CI reads zero secrets and uploads zero artifacts.
if grep -Fq 'secrets.' "${WORKFLOW_FILE}"; then
  fail 'workflow must not read secrets'
fi
if grep -Fq 'actions/upload-artifact' "${WORKFLOW_FILE}"; then
  fail 'workflow must not upload artifacts'
fi

printf 'repository policy contract passed\n'
