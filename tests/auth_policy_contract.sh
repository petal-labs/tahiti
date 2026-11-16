#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'authentication policy contract failed: %s\n' "$1" >&2
  exit 1
}

for file in \
  crates/tahiti-auth/Cargo.toml \
  crates/tahiti-auth/src/authenticator.rs \
  crates/tahiti-auth/src/middleware.rs \
  docs/adr/002-workload-authentication.md \
  docs/adr/003-authorization-context.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

grep -Fq 'verify_strict' "${ROOT_DIR}/crates/tahiti-auth/src/authenticator.rs" ||
  fail 'strict Ed25519 verification is missing'
grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-auth/src/authenticator.rs" ||
  fail 'signed claim schema is not closed'
if grep -Eq 'tenant|workspace|run' "${ROOT_DIR}/crates/tahiti-auth/src/authenticator.rs"; then
  fail 'authorization identity appears in signed workload claims'
fi

grep -Fq 'name: Authenticated request identity' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'authentication CI job is missing'
grep -Fq 'cargo test -p tahiti-auth --all-targets' \
  "${ROOT_DIR}/.github/workflows/ci.yml" || fail 'authentication tests are missing from CI'

if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-auth/src"; then
  fail 'authentication boundary emits potentially sensitive logs or traces'
fi

printf 'authentication policy contract passed\n'
