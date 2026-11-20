#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-azure/src/audit.rs
readonly ADR=docs/adr/049-append-only-external-audit.md

fail() {
  printf 'external audit contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}" crates/tahiti-azure/tests/blob_audit.rs "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Every sink that had only a memory implementation has the external one.
for sink in BrokerAuditSink ApprovalAuditSink RevocationAuditSink MemoryAuditSink \
  VolumeAuditSink EgressAuditSink RuntimeAuditSink; do
  assert_contains "${SRC}" "impl ${sink} for BlobAuditSink"
done

# Every record is appended at the expected end and chained.
assert_contains crates/tahiti-azure/src/blob.rs 'x-ms-blob-condition-appendpos'
assert_contains "${SRC}" 'prev: &segment.last_hash'
assert_contains "${SRC}" 'segment.poisoned = true'
assert_contains "${SRC}" 'pub fn verify_segment'
assert_contains crates/tahiti-azure/tests/blob_audit.rs \
  'fn a_dropped_reordered_injected_or_altered_line_is_detected'
assert_contains crates/tahiti-azure/tests/blob_audit.rs \
  'fn an_unconfirmed_append_fails_and_the_log_continues_in_a_linked_segment'
assert_contains crates/tahiti-azure/tests/blob_audit.rs \
  'fn the_broker_path_records_every_decision_before_it_takes_effect'

# Each record schema is pinned by a golden test in the event's own crate.
for file in crates/tahiti-broker/src/audit.rs crates/tahiti-broker/src/approval_audit.rs \
  crates/tahiti-broker/src/revocation_audit.rs crates/tahiti-memory/src/audit.rs \
  crates/tahiti-workspace/src/audit.rs crates/tahiti-egress/src/audit.rs \
  crates/tahiti-driver-k8s/src/runtime.rs; do
  assert_contains "${file}" 'fn the_audit_record_schema_is_stable'
done

# The outage is a registered fault with a runbook entry, and the log is
# documented.
assert_contains security/recovery.json '"id": "FAULT-AUDIT-002", "category": "external-audit-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-AUDIT-002` |'
assert_contains docs/configuration.md '## External audit'
assert_contains docs/configuration.md 'allowProtectedAppendWrites'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains .github/workflows/ci.yml './tests/external_audit_contract.sh'

# A live run against an immutable container passed and was torn down, and
# the fake keeps Azure's refusal of a write without a length.
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-external-audit.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"code": "AppendPositionConditionNotMet"'
assert_contains "${EVIDENCE}" '"code": "BlobImmutableDueToPolicy"'
assert_contains "${EVIDENCE}" '"resource_group_exists": false'
assert_contains "${ADR}" "${EVIDENCE}"
assert_contains crates/tahiti-azure/src/testing.rs 'MissingContentLengthHeader'

printf 'external audit contract passed\n'
