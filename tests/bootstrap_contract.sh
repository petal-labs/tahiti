#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly WORKFLOW_FILE="${ROOT_DIR}/.github/workflows/ci.yml"

fail() {
  printf 'bootstrap contract failed: %s\n' "$1" >&2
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

assert_file Cargo.toml
assert_file rust-toolchain.toml
assert_file crates/tahiti/Cargo.toml
assert_file crates/tahiti/src/main.rs
assert_file .github/workflows/ci.yml
assert_file LICENSE
assert_file CONTRIBUTING.md
assert_file SECURITY.md
assert_file CODE_OF_CONDUCT.md
assert_file docs/architecture.md
assert_file scripts/test-bootstrap-gates.sh

assert_contains Cargo.toml '^resolver = "3"$'
for member in tahiti tahiti-auth tahiti-driver tahiti-driver-k8s tahiti-egress tahiti-guest-channel tahiti-manager tahiti-protocol tahiti-tls tahiti-workspace; do
  assert_contains Cargo.toml "\"crates/${member}\""
done
assert_contains Cargo.toml '^edition = "2024"$'
assert_contains rust-toolchain.toml '^channel = "1\.100\.0"$'
assert_contains .github/workflows/ci.yml 'cargo fmt --all --check'
assert_contains .github/workflows/ci.yml 'cargo clippy --workspace --all-targets --all-features -- -D warnings'
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
assert_contains .github/workflows/ci.yml './tests/bootstrap_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/test-bootstrap-gates.sh'

while IFS= read -r action_reference; do
  [[ "${action_reference}" =~ uses:[[:space:]]+[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$) ]] ||
    fail "workflow action is not pinned to a full commit SHA: ${action_reference}"
done < <(grep -E '^[[:space:]]*uses:' "${WORKFLOW_FILE}")

printf 'bootstrap contract passed\n'
