#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'TLS policy contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_file crates/tahiti-tls/Cargo.toml
assert_file crates/tahiti-tls/src/lib.rs
assert_file crates/tahiti-tls/tests/tls_policy.rs
assert_file scripts/check-tls-features.sh
assert_file docs/security.md

# Single crypto_provider() boundary: crypto::ring is forbidden anywhere in
# crates/, and crypto::aws_lc_rs may appear only inside crates/tahiti-tls/src/lib.rs.
if grep -R -Eq 'crypto::ring' "${ROOT_DIR}/crates"; then
  fail 'deprecated rustls::crypto::ring reference found in crates/'
fi

provider_hits="$(grep -R -l -E 'crypto::aws_lc_rs' "${ROOT_DIR}/crates" || true)"
if [[ "${provider_hits}" != "${ROOT_DIR}/crates/tahiti-tls/src/lib.rs" ]]; then
  fail "crypto provider reference found outside crates/tahiti-tls/src/lib.rs: ${provider_hits}"
fi

# Every rustls ServerConfig/ClientConfig builder must go through tahiti-tls
# and set TLS 1.3 explicitly; no implicit default protocol versions or
# providerless builders anywhere in crates/.
if grep -R -Eq 'with_safe_default_protocol_versions|(ServerConfig|ClientConfig)::builder\(' "${ROOT_DIR}/crates"; then
  fail 'implicit protocol versions or providerless rustls config builder found in crates/'
fi

builder_hits="$(grep -R -l -E '(ServerConfig|ClientConfig)::builder_with_' "${ROOT_DIR}/crates" || true)"
if [[ "${builder_hits}" != "${ROOT_DIR}/crates/tahiti-tls/src/lib.rs" ]]; then
  fail "direct rustls builder_with_* call found outside crates/tahiti-tls/src/lib.rs: ${builder_hits}"
fi

# tahiti-tls enforces aws-lc-rs, explicit TLS 1.3, 256-bit internal cipher
# suites, explicit key-exchange policy, and pinned key algorithm.
assert_contains crates/tahiti-tls/Cargo.toml 'rustls = { version = "0.23.49"'
assert_contains crates/tahiti-tls/src/lib.rs 'rustls::crypto::aws_lc_rs::default_provider'
assert_contains crates/tahiti-tls/src/lib.rs 'builder_with_provider'
assert_contains crates/tahiti-tls/src/lib.rs 'builder_with_details'
assert_contains crates/tahiti-tls/src/lib.rs '&[&rustls::version::TLS13]'
assert_contains crates/tahiti-tls/src/lib.rs 'CipherSuite::TLS13_AES_256_GCM_SHA384'
assert_contains crates/tahiti-tls/src/lib.rs 'CipherSuite::TLS13_CHACHA20_POLY1305_SHA256'
assert_contains crates/tahiti-tls/src/lib.rs 'pub static KEY_ALGORITHM: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;'
assert_contains crates/tahiti-tls/src/lib.rs 'pub enum KeyExchangePolicy'

# No implicit rcgen::KeyPair::generate() calls anywhere in crates/, and no
# direct KeyPair::generate_for() calls in production code outside tahiti-tls.
if grep -R -Eq 'KeyPair::generate\(' "${ROOT_DIR}/crates"; then
  fail 'implicit rcgen::KeyPair::generate() call found in crates/'
fi

keygen_hits="$(grep -R -l -E 'KeyPair::generate_for\(' "${ROOT_DIR}"/crates/*/src || true)"
if [[ "${keygen_hits}" != "${ROOT_DIR}/crates/tahiti-tls/src/lib.rs" ]]; then
  fail "direct KeyPair::generate_for() call found in production code outside crates/tahiti-tls/src/lib.rs: ${keygen_hits}"
fi

# tahiti-tls must never expose dangerous verifiers or log key material.
if grep -R -Eq 'dangerous\(|println!|eprintln!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-tls/src"; then
  fail 'crates/tahiti-tls/src contains dangerous() verifier or logging'
fi

# No Tahiti workspace manifest may enable rustls/tls12 or ring directly.
if grep -Eq 'tls12|"ring"|^ring[[:space:]]*=' "${ROOT_DIR}"/crates/*/Cargo.toml; then
  fail 'a workspace Cargo.toml directly enables tls12 or ring'
fi

# CI and development docs must wire both the static contract and feature-tree check.
assert_contains .github/workflows/ci.yml './tests/tls_policy_contract.sh'
assert_contains .github/workflows/ci.yml './scripts/check-tls-features.sh'
assert_contains docs/development.md './tests/tls_policy_contract.sh'
assert_contains docs/development.md './scripts/check-tls-features.sh'

# Cluster PKI pins an explicit kubeadm encryptionAlgorithm and provides an
# etcd Secrets EncryptionConfiguration template (#217).
assert_file deploy/cluster/kubeadm.yaml
assert_file deploy/cluster/encryption-config.example.yaml
assert_contains deploy/cluster/kubeadm.yaml 'encryptionAlgorithm: ECDSA-P384'
assert_contains deploy/cluster/encryption-config.example.yaml 'kind: EncryptionConfiguration'

printf 'TLS policy contract passed\n'
