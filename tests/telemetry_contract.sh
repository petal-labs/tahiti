#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly CRATE="crates/tahiti-telemetry"
readonly PACKAGE="integrations/petalflow/telemetry"
readonly FIXTURE="protocol/fixtures/telemetry/references-v1.json"

fail() {
  printf 'Telemetry contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${CRATE}/src/lib.rs" "${CRATE}/src/event.rs" "${CRATE}/src/reference.rs" "${CRATE}/src/sink.rs" \
  "${CRATE}/tests/telemetry_schema.rs" "${PACKAGE}/handler.go" "${PACKAGE}/references.go" "${PACKAGE}/schema.go" \
  "${PACKAGE}/telemetry_test.go" "${PACKAGE}/e2e_test.go" "${FIXTURE}" docs/adr/043-telemetry-schema.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Both implementations speak schema v1 and reproduce the shared vectors.
assert_contains "${CRATE}/src/event.rs" 'pub const TELEMETRY_SCHEMA_VERSION: u16 = 1;'
assert_contains "${PACKAGE}/schema.go" 'const SchemaVersion = 1'
assert_contains "${FIXTURE}" '"version": 1'
assert_contains "${CRATE}/tests/telemetry_schema.rs" 'protocol/fixtures/telemetry/references-v1.json'
assert_contains "${PACKAGE}/telemetry_test.go" 'protocol/fixtures/telemetry/references-v1.json'

# Every audited component maps into the schema and observes audit first.
for crate in tahiti-broker tahiti-memory tahiti-browser tahiti-artifacts; do
  source="crates/${crate}/src/telemetry.rs"
  [[ -f "${ROOT_DIR}/${source}" ]] || fail "missing ${source}"
  assert_contains "${source}" 'impl ToTelemetry for'
  assert_contains "${source}" 'self.observe(event, |audit| audit.record(event))'
done
assert_contains "${CRATE}/src/sink.rs" '        record(&self.audit)?;'

# The Go handler never reads payload fields that carry content or digests.
for field in arguments_digest argv path content cwd tool_name lease_id; do
  if grep -Fq "\"${field}\"" "${ROOT_DIR}/${PACKAGE}/handler.go"; then
    fail "the Go handler reads the ${field} payload field"
  fi
done

for test_name in \
  TestReferencesMatchTheSharedCrossLanguageVectors \
  TestEventsMapToTheClosedV1SchemaWithKeyedReferences \
  TestFailuresAndDenialsAreObservableAndFreeTextIsDropped \
  TestOnlyKnownTahitiEventsAreTraced \
  TestLateGuardEventsJoinTheRunTrace \
  TestHandlerConfigurationIsRequired \
  TestARunProducesOneCorrelatedTraceAcrossSandboxCommandAndPolicy \
  TestDenialsAndFailuresStayObservableWithoutGuestLogs; do
  grep -Fq "func ${test_name}(t *testing.T)" "${ROOT_DIR}/${PACKAGE}"/*_test.go || fail "missing test ${test_name}"
done
for test_name in \
  references_match_the_shared_cross_language_vectors \
  references_are_keyed_domain_separated_and_reveal_nothing \
  events_follow_the_closed_v1_schema \
  outcomes_follow_names_and_names_are_closed \
  codes_refuse_free_text_and_ids_are_unique \
  telemetry_follows_the_authoritative_audit_and_never_blocks_it \
  concurrent_observation_records_every_event_once; do
  grep -Fq "fn ${test_name}()" "${ROOT_DIR}/${CRATE}/tests/telemetry_schema.rs" || fail "missing test ${test_name}"
done

assert_contains .github/workflows/ci.yml './tests/telemetry_contract.sh'
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
# The Go telemetry tests run in the PetalFlow lifecycle job's race-enabled suite.
assert_contains .github/workflows/ci.yml 'go test -race ./...'
assert_contains README.md './tests/telemetry_contract.sh'
assert_contains README.md 'docs/adr/043-telemetry-schema.md'

printf 'Telemetry contract passed.\n'
