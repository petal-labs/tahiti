#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly DRIVER_SOURCE="${ROOT_DIR}/crates/tahiti-driver/src/driver.rs"

fail() {
  printf 'sandbox driver contract failed: %s\n' "$1" >&2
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

assert_file crates/tahiti-driver/Cargo.toml
assert_file crates/tahiti-driver/src/driver.rs
assert_file crates/tahiti-driver/tests/lifecycle_contract.rs
assert_file docs/sandbox-driver.md

assert_contains crates/tahiti-driver/Cargo.toml 'tahiti-protocol = { version = "0.1.0", path = "../tahiti-protocol" }'
assert_contains .github/workflows/ci.yml 'name: Sandbox driver lifecycle'
assert_contains .github/workflows/ci.yml 'cargo test -p tahiti-driver --all-targets'

method_count="$(grep -Ec '^[[:space:]]*fn (create|status|destroy)<' "${DRIVER_SOURCE}")"
[[ "${method_count}" -eq 3 ]] || fail 'trait must expose exactly create, status, and destroy'

if grep -Eq 'fn (exec|read|write|network|credential|privileged)' "${DRIVER_SOURCE}"; then
  fail 'trait exposes a prohibited capability'
fi

if grep -REiq 'kubernetes|k8s|kube::' "${ROOT_DIR}/crates/tahiti-driver/src"; then
  fail 'runtime-neutral crate exposes Kubernetes-specific models'
fi

printf 'sandbox driver contract passed\n'
