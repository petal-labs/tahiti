#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-cortex/src
readonly TESTS=crates/tahiti-cortex/tests/cortex_transport.rs
readonly ADR=docs/adr/053-cortex-mcp-transport.md

fail() {
  printf 'cortex transport contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/transport.rs" "${SRC}/sse.rs" "${SRC}/credential.rs" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The transport that had only test doubles is real, and speaks MCP.
assert_contains "${SRC}/transport.rs" 'impl CortexTransport for CortexSseTransport'
assert_contains "${SRC}/transport.rs" '"method": "initialize"'
assert_contains "${SRC}/transport.rs" '"method": "tools/call"'
# Every request is authenticated, and the endpoint stays on the origin.
assert_contains "${SRC}/transport.rs" '.header(AUTHORIZATION, authorization(token)?)'
assert_contains "${SRC}/transport.rs" 'data.strip_prefix(self.origin.as_str())'
# A failure is classified by whether the tool call was sent.
assert_contains "${SRC}/transport.rs" 'Self::Before => CortexError::unavailable()'
assert_contains "${SRC}/transport.rs" 'Self::After => CortexError::outcome_unknown()'
assert_contains "${TESTS}" 'fn a_failure_before_the_tool_call_is_retry_safe'
assert_contains "${TESTS}" 'fn a_failure_after_the_tool_call_leaves_a_write_unknown_and_a_read_retryable'
assert_contains "${TESTS}" 'fn cortex_refusing_the_call_is_rejected_without_its_message'
assert_contains "${TESTS}" 'fn an_oversized_reply_or_stream_fails_closed'
# Cortex treats an expected version of 0 as no condition, so it is refused.
assert_contains crates/tahiti-memory/src/request.rs 'if expected_version == Some(0) {'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"/*.rs; then
  fail 'the Cortex transport writes to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-CORTEX-001", "category": "cortex-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-CORTEX-001` |'
assert_contains docs/configuration.md 'CortexSseTransport::new(endpoint, roots, tokens)'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains docs/adr/042-cortex-namespace-broker.md 'ADR-053'
assert_contains .github/workflows/ci.yml './tests/cortex_transport_contract.sh'

# A live run against real Cortex behind the proxy passed and was torn down.
readonly EVIDENCE=runtime/evidence/cortex-2026-11-20-mcp-transport.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"cortex_cli_tenant_b_namespace": "Key not found"'
assert_contains "${EVIDENCE}" '"listening_ports": 0'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'cortex transport contract passed\n'
