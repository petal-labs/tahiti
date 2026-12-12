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
  crates/tahiti-egress/tests/egress_proxy.rs docs/architecture.md \
  docs/security.md crates/tahiti-guest-channel/src/egress.rs; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

assert_contains "${SRC}/proxy.rs" 'tahiti_tls::server_config_builder_with_details'
assert_contains "${SRC}/proxy.rs" 'tahiti_tls::client_config_builder_with_details'
assert_contains crates/tahiti-tls/src/lib.rs '.with_protocol_versions(&[&rustls::version::TLS13])'
if grep -Fq 'with_safe_default_protocol_versions' "${ROOT_DIR}/${SRC}/proxy.rs"; then
  fail 'egress proxy uses implicit protocol versions instead of explicit TLS 1.3'
fi
assert_contains "${SRC}/proxy.rs" 'WebPkiClientVerifier::builder_with_provider'
assert_contains "${SRC}/proxy.rs" '.is_active(grant.authorization(), grant.target())'
assert_contains "${SRC}/policy.rs" 'impl DestinationPolicy for DenyAll'
assert_contains crates/tahiti-guest-channel/src/egress.rs 'pub const EGRESS_NAME_SUFFIX: &str = ".egress.guest.tahiti.internal";'
# The egress and guest credential tests run in the workspace-wide Unit tests job.
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
assert_contains .github/workflows/ci.yml './tests/egress_proxy_contract.sh'
[[ -f "${ROOT_DIR}/crates/tahiti-egress/tests/dns_policy.rs" ]] || fail 'missing DNS policy tests'
# Literal addresses are never allowlisted, and one unsafe address denies the
# whole answer.
assert_contains "${SRC}/policy.rs" 'return PolicyVerdict::deny(DenyReason::IpLiteral, Vec::new());'
assert_contains "${SRC}/policy.rs" 'if !resolved.iter().copied().all(is_public) {'
# No opaque tunnels: every tunnel is intercepted HTTP/1.1.
[[ -f "${ROOT_DIR}/crates/tahiti-egress/tests/egress_http.rs" ]] || fail 'missing HTTP relay tests'
if grep -REq 'copy_bidirectional' "${ROOT_DIR}/${SRC}/proxy.rs" "${ROOT_DIR}/${SRC}/relay.rs"; then
  fail 'the proxy relays opaque bytes'
fi
if grep -REq 'dangerous|NoVerifier|ServerCertVerified::assertion' "${ROOT_DIR}/${SRC}"; then
  fail 'the proxy can skip destination certificate verification'
fi
[[ "$(grep -c 'config.alpn_protocols = vec!\[HTTP_1_1.to_vec()\];' "${ROOT_DIR}/${SRC}/proxy.rs")" == 2 ]] ||
  fail 'interception is not limited to HTTP/1.1'
assert_contains "${SRC}/relay.rs" 'pub const MAX_REDIRECTS: usize = 10;'
assert_contains "${SRC}/relay.rs" '&& !vet_redirect(relay, location.as_bytes()).await'
# Budgets and request audit.
[[ -f "${ROOT_DIR}/crates/tahiti-egress/tests/egress_quota.rs" ]] || fail 'missing quota tests'
assert_contains "${SRC}/relay.rs" 'if let Err(kind) = relay.inner.ledger.begin_request(&relay.subject, now_ms) {'
assert_contains "${SRC}/relay.rs" 'if !relay.record(started) {'
assert_contains "${SRC}/relay.rs" 'Direction::Up,'
assert_contains "${SRC}/relay.rs" 'Metered::new(body, meter, Direction::Down, Some(guard))'
assert_contains "${SRC}/relay.rs" 'pub const MAX_AUDIT_PATH_BYTES: usize = 256;'
if grep -Eq 'path_and_query' <(sed -n '/^fn redact_path/,/^}/p' "${ROOT_DIR}/${SRC}/relay.rs"); then
  fail 'audit paths can carry query strings'
fi
# The proxy resolves names only through its Resolver, and dials only the
# pinned address through its UpstreamConnector.
if [[ "$(grep -R -c 'lookup_host' "${ROOT_DIR}/${SRC}" | awk -F: '{sum += $2} END {print sum}')" != 1 ]]; then
  fail 'name resolution happens outside SystemResolver'
fi
if [[ "$(grep -c 'TcpStream::connect(' "${ROOT_DIR}/${SRC}/proxy.rs")" != 1 ]]; then
  fail 'the proxy dials upstream outside its connector'
fi

# Identity comes only from the verified certificate and the manager's grant:
# the CONNECT phase never reads header values. (Inside a tunnel the relay
# reads Host and strips hop-by-hop headers, but never derives identity.)
if grep -Eiq 'proxy-authorization|x-tahiti|x-forwarded|header_value|\.headers' \
  "${ROOT_DIR}/${SRC}/proxy.rs" "${ROOT_DIR}/${SRC}/request.rs"; then
  fail 'egress proxy reads CONNECT request headers'
fi
if grep -Eiq 'x-tahiti|x-forwarded|EgressSubject::new' "${ROOT_DIR}/${SRC}/relay.rs"; then
  fail 'the relay derives identity from request data'
fi
if grep -REq 'println!|eprintln!|dbg!|tracing::|log::' "${ROOT_DIR}/${SRC}"; then
  fail 'egress proxy source logs'
fi

printf 'egress proxy contract passed\n'
