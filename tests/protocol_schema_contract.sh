#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'protocol schema contract failed: %s\n' "$1" >&2
  exit 1
}

for file in \
  protocol/openapi.yaml \
  docs/adr/009-control-protocol.md \
  docs/adr/038-protocol-clients.md \
  docs/adr/041-lease-fenced-durable-resume.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

grep -Eq '^openapi: 3[.]0[.]3$' "${ROOT_DIR}/protocol/openapi.yaml" ||
  fail 'OpenAPI version is not pinned'
grep -Fq '#/components/parameters/IdempotencyKey' "${ROOT_DIR}/protocol/openapi.yaml" ||
  fail 'sandbox acquisition does not require an idempotency key'
[[ "$(grep -Ec '^[[:space:]]+additionalProperties: false$' "${ROOT_DIR}/protocol/openapi.yaml")" -ge 6 ]] ||
  fail 'public object schemas are not closed'
# Every data-plane operation names the lease it acts under (ADR-041).
[[ "$(grep -Fc -- '- $ref: "#/components/parameters/LeaseId"' "${ROOT_DIR}/protocol/openapi.yaml")" -eq 5 ]] ||
  fail 'a data-plane operation does not require Tahiti-Lease-Id'
for code in stale_lease lease_conflict; do
  grep -Eq "^[[:space:]]+- ${code}$" "${ROOT_DIR}/protocol/openapi.yaml" || fail "missing error code ${code}"
done

# Renewal is public, and the server alone chooses how long a lease lasts.
grep -Fq 'operationId: renewLease' "${ROOT_DIR}/protocol/openapi.yaml" ||
  fail 'lease renewal is not a public operation'
renew_schema="$(awk '/^    LeaseRenewRequest:$/ { inside = 1; next } inside && /^    [A-Za-z]+:$/ { exit } inside { print }' \
  "${ROOT_DIR}/protocol/openapi.yaml")"
[[ -n "${renew_schema}" ]] || fail 'LeaseRenewRequest is missing'
grep -Fq 'additionalProperties: false' <<<"${renew_schema}" || fail 'LeaseRenewRequest is not closed'
if grep -Eq 'duration|expires' <<<"${renew_schema}"; then
  fail 'a client can choose its lease duration'
fi

if grep -R -Eq 'tenant_?id' "${ROOT_DIR}/protocol/openapi.yaml" \
  "${ROOT_DIR}/crates/tahiti-protocol/src"; then
  fail 'tenant identity appears in a public request model'
fi

# Golden exchanges remain published for all external tahiti-client-* repositories.
[[ "$(find "${ROOT_DIR}/protocol/fixtures/http" -name '*.json' | wc -l)" -ge 30 ]] ||
  fail 'shared golden HTTP exchanges are missing'
for fixture in incompatible-major-426 response-too-large response-unknown-field \
  request-tenant-field request-sandbox-tenant-field error-stale-lease error-lease-conflict \
  request-missing-lease-id request-invalid-lease-id exec-negotiated-below-lease-fencing \
  response-claim-without-lease renew-lease renew-lease-negotiated-below-renewal \
  error-renew-stale-lease request-renew-lease-id-traversal \
  exec-accepted exec-completed exec-nonzero-exit exec-truncated exec-timed-out exec-cancelled; do
  [[ -f "${ROOT_DIR}/protocol/fixtures/http/${fixture}.json" ]] ||
    fail "missing golden exchange ${fixture}"
done

printf 'protocol schema contract passed\n'
