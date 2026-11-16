#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'guest channel contract failed: %s\n' "$1" >&2
  exit 1
}

for file in \
  crates/tahiti-guest-channel/Cargo.toml \
  crates/tahiti-guest-channel/src/bundle.rs \
  crates/tahiti-guest-channel/src/issuer.rs \
  crates/tahiti-guest-channel/src/server.rs \
  crates/tahiti-guest-channel/src/client.rs \
  crates/tahiti-guest-channel/src/startup.rs \
  crates/tahiti-guest-channel/src/main.rs \
  crates/tahiti-guest-channel/src/tests.rs \
  crates/tahiti-guest-channel/tests/guest_channel.rs \
  docs/adr/012-guest-channel.md \
  docs/guest-channel.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/bundle.rs" ||
  fail 'guest bundle schema is not closed'
grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/wire.rs" ||
  fail 'guest wire schema is not closed'
for file in server.rs client.rs; do
  grep -Fq '&[&rustls::version::TLS13]' \
    "${ROOT_DIR}/crates/tahiti-guest-channel/src/${file}" ||
    fail "${file} does not restrict the channel to TLS 1.3"
done
grep -Fq 'WebPkiClientVerifier' "${ROOT_DIR}/crates/tahiti-guest-channel/src/server.rs" ||
  fail 'guest does not require client certificates'
grep -Fq 'pub const MAX_CREDENTIAL_LIFETIME_MS: u64 = 900_000;' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/issuer.rs" ||
  fail 'credential lifetime bound is missing'
grep -Fq 'name: Authenticated guest channel' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'guest channel CI job is missing'
grep -Fq 'cargo test -p tahiti-guest-channel --all-targets' \
  "${ROOT_DIR}/.github/workflows/ci.yml" || fail 'guest channel tests are missing from CI'

if grep -R -Eq 'aws_lc_rs|aws-lc-rs|tls12' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/Cargo.toml"; then
  fail 'guest channel enables an unreviewed crypto backend or TLS 1.2'
fi
if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-guest-channel/src"; then
  fail 'guest channel boundary emits potentially sensitive logs or traces'
fi
if grep -Eq '^[[:space:]]+[a-z_]*(ca_private_key|signing_key|token|endpoint)[a-z_]*: ' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/bundle.rs"; then
  fail 'guest bundle can represent control-plane credential material'
fi

printf 'guest channel contract passed\n'
