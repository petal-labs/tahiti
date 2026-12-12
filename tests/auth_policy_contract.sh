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
  crates/tahiti-auth/src/context.rs \
  crates/tahiti-auth/src/error.rs \
  crates/tahiti-auth/src/validation.rs \
  crates/tahiti-auth/tests/identity_binding.rs \
  docs/architecture.md \
  docs/security.md \
  SECURITY.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Unused Ed25519 bearer-token middleware and ed25519-dalek are removed (#218);
# production identity comes solely from verified TLS 1.3 mTLS SPIFFE URI SANs.
if grep -R -Eq 'Ed25519Authenticator|AuthMiddleware|RequestMetadata|ed25519-dalek|ed25519_dalek' "${ROOT_DIR}/crates"; then
  fail 'removed bearer-token authenticator or ed25519-dalek reference found in crates/'
fi

grep -Fq 'AuthorizationContext { redacted: true }' "${ROOT_DIR}/crates/tahiti-auth/src/context.rs" ||
  fail 'AuthorizationContext Debug redaction is missing'
grep -Fq 'IdentityBinding { redacted: true }' "${ROOT_DIR}/crates/tahiti-auth/src/context.rs" ||
  fail 'IdentityBinding Debug redaction is missing'
grep -Fq 'pub fn bind_verified_credential(' "${ROOT_DIR}/crates/tahiti-auth/src/context.rs" ||
  fail 'verified credential binding entry point is missing'

# The authentication tests run in the workspace-wide Unit tests job.
grep -Fq 'cargo test --workspace --all-targets --all-features' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'authentication tests are missing from CI'

if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-auth/src"; then
  fail 'authentication boundary emits potentially sensitive logs or traces'
fi

# Security docs must maintain the crypto inventory (CBOM) and PQ status (#218).
grep -Fq '## Cryptography and Post-Quantum Status' "${ROOT_DIR}/docs/security.md" ||
  fail 'docs/security.md is missing Cryptography and Post-Quantum Status section'
grep -Fq 'docs/security.md#cryptography-and-post-quantum-status' "${ROOT_DIR}/SECURITY.md" ||
  fail 'SECURITY.md does not link to the crypto inventory in docs/security.md'

printf 'authentication policy contract passed\n'
