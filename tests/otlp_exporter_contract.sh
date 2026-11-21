#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-otlp/src
readonly TESTS=crates/tahiti-otlp/tests/otlp_exporter.rs
readonly ADR=docs/adr/054-otlp-log-exporter.md

fail() {
  printf 'otlp exporter contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/exporter.rs" "${SRC}/encode.rs" "${SRC}/config.rs" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The sink that had only an in-memory implementation is real.
assert_contains "${SRC}/exporter.rs" 'impl TelemetrySink for OtlpLogExporter'
# Emit only queues, so the audited operation never waits on the collector.
assert_contains "${SRC}/exporter.rs" 'match sender.try_send(Message::Event(Box::new(event.clone()))) {'
if grep -Eq '\.send\(Message::Event' "${ROOT_DIR}/${SRC}/exporter.rs"; then
  fail 'emit can block on the queue'
fi
# Only the event's schema attributes are exported.
assert_contains "${SRC}/encode.rs" '.attributes()'
assert_contains "${SRC}/config.rs" 'pub const OTLP_LOGS_PATH: &str = "/v1/logs";'
assert_contains "${SRC}/config.rs" 'pub const MAX_OTLP_ATTEMPTS: u32 = 3;'
assert_contains "${TESTS}" 'fn emit_never_blocks_and_a_full_queue_is_counted'
assert_contains "${TESTS}" 'fn a_refused_or_redirected_export_is_dropped_without_a_retry'
assert_contains "${TESTS}" 'fn partial_success_malformed_and_oversized_answers_are_counted'
assert_contains "${TESTS}" 'fn events_are_exported_as_otlp_json_log_records'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"/*.rs; then
  fail 'the OTLP exporter writes to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-TELEMETRY-001", "category": "telemetry-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-TELEMETRY-001` |'
assert_contains docs/configuration.md 'OtlpConfig::new(endpoint, service_name)'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains docs/adr/043-telemetry-schema.md 'ADR-054'
assert_contains .github/workflows/ci.yml './tests/otlp_exporter_contract.sh'

# A live run against a real collector passed and was torn down.
readonly EVIDENCE=runtime/evidence/otlp-2026-11-20-log-exporter.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"records_match_their_events": true'
assert_contains "${EVIDENCE}" '"listening_ports": 0'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'otlp exporter contract passed\n'
