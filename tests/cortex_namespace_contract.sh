#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly CRATE="crates/tahiti-memory"

fail() {
  printf 'Cortex namespace broker contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in Cargo.toml src/lib.rs src/audit.rs src/binding.rs src/broker.rs src/error.rs src/request.rs \
  src/result.rs src/transport.rs src/validation.rs tests/namespace_broker.rs; do
  [[ -f "${ROOT_DIR}/${CRATE}/${file}" ]] || fail "missing ${CRATE}/${file}"
done
[[ -f "${ROOT_DIR}/docs/adr/042-cortex-namespace-broker.md" ]] || fail 'missing ADR-042'

# The broker reaches Cortex only through the transport trait; it opens no
# connection and spawns nothing itself.
if grep -Eq '\b(reqwest|hyper|tokio|ureq)\b' "${ROOT_DIR}/${CRATE}/Cargo.toml"; then
  fail 'the broker crate depends on a network client'
fi
for source in "${ROOT_DIR}/${CRATE}"/src/*.rs; do
  if grep -Eq 'std::(net|process)' "${source}"; then
    fail "$(basename "${source}") opens connections or processes"
  fi
done

# Requests are closed and name no namespace, identity, or credential.
grep -B1 '^struct RequestWire {' "${ROOT_DIR}/${CRATE}/src/request.rs" | grep -Fq '#[serde(deny_unknown_fields)]' ||
  fail 'memory requests accept unknown fields'
if awk '/^struct RequestWire \{/,/^\}/' "${ROOT_DIR}/${CRATE}/src/request.rs" |
  grep -Eq '^[[:space:]]+(namespace|tenant|workspace|run|run_id|credential|token)[[:space:]]*:'; then
  fail 'a memory request can carry a namespace, identity, or credential'
fi
# The namespace comes from the binding of the authenticated tenant and
# workspace, and the run from the authenticated identity.
assert_contains "${CRATE}/src/broker.rs" '.lookup(authorization.tenant(), authorization.workspace())'
assert_contains "${CRATE}/src/broker.rs" 'arguments(operation, authorization.run())'
assert_contains "${CRATE}/src/broker.rs" 'self.manager.active_lease(authorization, request.target())'
assert_contains "${CRATE}/src/transport.rs" 'arguments.insert("namespace".to_owned()'
# Mapping, errors, and audit records are versioned.
assert_contains "${CRATE}/src/binding.rs" 'pub const NAMESPACE_BINDINGS_VERSION: u16 = 1;'
assert_contains "${CRATE}/src/error.rs" 'pub const MEMORY_ERROR_VERSION: u16 = 1;'
assert_contains "${CRATE}/src/audit.rs" 'pub const MEMORY_AUDIT_VERSION: u16 = 1;'

for test_name in \
  an_authorized_run_reads_and_writes_only_its_namespace \
  cross_namespace_cross_tenant_and_stale_lease_access_is_rejected_at_the_broker \
  expired_identity_and_expired_leases_cannot_reach_cortex \
  payload_supplied_namespace_identity_and_credentials_are_refused \
  run_scoped_context_is_bound_to_the_trusted_run \
  requests_are_typed_and_bounded \
  namespace_bindings_are_versioned_strict_and_bounded \
  errors_are_versioned_stable_and_redacted \
  an_unavailable_audit_fails_closed_before_cortex \
  cortex_credentials_and_internals_never_leave_the_broker \
  malformed_or_mismatched_cortex_replies_are_rejected \
  cancellation_failures_and_retries_are_classified \
  concurrent_conditional_writes_have_exactly_one_winner; do
  grep -Fq "fn ${test_name}()" "${ROOT_DIR}/${CRATE}/tests/namespace_broker.rs" ||
    fail "missing test ${test_name}"
done

assert_contains .github/workflows/ci.yml './tests/cortex_namespace_contract.sh'
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
assert_contains README.md './tests/cortex_namespace_contract.sh'
assert_contains README.md 'docs/adr/042-cortex-namespace-broker.md'

printf 'Cortex namespace broker contract passed.\n'
