#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-azure/src
readonly GO=integrations/petalflow/blobbindings.go
readonly ADR=docs/adr/048-azure-durable-state-stores.md

fail() {
  printf 'azure state store contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/blob.rs" "${SRC}/snapshot.rs" "${SRC}/token.rs" "${SRC}/testing.rs" \
  crates/tahiti-azure/tests/blob_state_stores.rs crates/tahiti-azure/tests/workload_identity.rs \
  "${GO}" integrations/petalflow/blobbindings_test.go "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# TLS 1.3 only, with explicit roots, and no TLS 1.2 in the dependency graph
# (ADR-012).
assert_contains "${SRC}/https.rs" 'rustls::version::TLS13'
assert_contains "${GO}" 'MinVersion: tls.VersionTLS13'
if grep -Eq 'tls12|aws_lc_rs|aws-lc-rs' "${ROOT_DIR}/crates/tahiti-azure/Cargo.toml"; then
  fail 'the Azure adapters enable TLS 1.2 or an unreviewed crypto backend'
fi
# No Azure SDK: the adapters speak the reviewed REST subset themselves.
if grep -Eq '^azure|azure_' "${ROOT_DIR}/crates/tahiti-azure/Cargo.toml" ||
  grep -Fq 'github.com/Azure/' "${ROOT_DIR}/integrations/petalflow/go.mod"; then
  fail 'an Azure SDK was added without review'
fi
# The in-process fakes are test support only.
assert_contains crates/tahiti-azure/src/lib.rs '#[cfg(feature = "testing")]'
if grep -R -Fq 'tahiti-azure' "${ROOT_DIR}/crates/tahiti/Cargo.toml" &&
  grep -F 'tahiti-azure' "${ROOT_DIR}/crates/tahiti/Cargo.toml" | grep -Fq 'testing'; then
  fail 'the service binary enables the Azure test fakes'
fi

# Every write is conditional, and a missing container is never empty state.
assert_contains "${SRC}/blob.rs" 'Precondition::Absent => builder.header(IF_NONE_MATCH, "*")'
assert_contains "${SRC}/blob.rs" 'Precondition::Matches(etag) => builder.header(IF_MATCH'
assert_contains "${SRC}/blob.rs" 'Some("BlobNotFound") => Ok(None)'
assert_contains "${GO}" '"If-None-Match", "*"'
assert_contains "${GO}" '"If-Match", etag'
assert_contains "${GO}" '== "BlobNotFound":'
assert_contains "${SRC}/testing.rs" 'UnconditionalWriteRefusedByFake'
assert_contains crates/tahiti-azure/tests/blob_state_stores.rs \
  'fn a_missing_container_is_never_read_as_empty_state'
assert_contains crates/tahiti-azure/tests/blob_state_stores.rs \
  'fn the_blob_stores_pass_the_memory_store_contract'
assert_contains integrations/petalflow/blobbindings_test.go \
  'func TestEveryBindingStorePassesTheContract'
assert_contains integrations/petalflow/blobbindings_test.go \
  'func TestConcurrentResumesOverTheBlobStoreProduceOneWriter'

# Tokens stay out of logs, errors, and Debug output.
if grep -R -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' \
  "${ROOT_DIR}/${SRC}"; then
  fail 'the Azure adapters write to the logs'
fi
if grep -Eq '"log"|log\.Print|fmt\.Print' "${ROOT_DIR}/${GO}"; then
  fail 'the Go binding store writes to the logs'
fi
assert_contains "${SRC}/token.rs" 'AccessToken { redacted: true }'
assert_contains "${SRC}/token.rs" 'value.set_sensitive(true)'
assert_contains "${GO}" 'http.ErrUseLastResponse'

# The outage is a registered fault with a runbook entry, and the adapters
# are documented.
assert_contains security/recovery.json '"id": "FAULT-STATE-001", "category": "state-store-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-STATE-001` |'
assert_contains docs/configuration.md '## Durable state stores'
assert_contains docs/configuration.md 'BlobBindingsConfig'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains .github/workflows/ci.yml './tests/azure_state_contract.sh'

# A live run against a real storage account passed and was torn down.
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-blob-state-stores.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"code": "BlobAlreadyExists"'
assert_contains "${EVIDENCE}" '"code": "ContainerNotFound"'
assert_contains "${EVIDENCE}" '"negotiated": "TLSv1.3"'
assert_contains "${EVIDENCE}" '"resource_group_exists": false'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'azure state store contract passed\n'
