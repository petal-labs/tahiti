#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-egress/src

fail() {
  printf 'egress proxy contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/proxy.rs" "${SRC}/request.rs" "${SRC}/client.rs" \
  crates/tahiti-egress/tests/egress_proxy.rs docs/adr/019-egress-proxy-identity.md \
  docs/egress-proxy.md crates/tahiti-guest-channel/src/egress.rs; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

assert_contains "${SRC}/proxy.rs" '.with_protocol_versions(&[&rustls::version::TLS13])'
assert_contains "${SRC}/proxy.rs" 'WebPkiClientVerifier::builder_with_provider'
assert_contains "${SRC}/proxy.rs" '.is_active(grant.authorization(), grant.target())'
assert_contains "${SRC}/policy.rs" 'impl DestinationPolicy for DenyAll'
assert_contains crates/tahiti-guest-channel/src/egress.rs 'pub const EGRESS_NAME_SUFFIX: &str = ".egress.guest.tahiti.internal";'
assert_contains .github/workflows/ci.yml 'name: Egress proxy identity'

# Identity comes only from the verified certificate and the manager's grant:
# the proxy never reads header values.
if grep -REiq 'proxy-authorization|x-tahiti|x-forwarded|header_value|\.headers' "${ROOT_DIR}/${SRC}"; then
  fail 'egress proxy source reads request headers'
fi
if grep -REq 'println!|eprintln!|dbg!|tracing::|log::' "${ROOT_DIR}/${SRC}"; then
  fail 'egress proxy source logs'
fi

printf 'egress proxy contract passed\n'
