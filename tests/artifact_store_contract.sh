#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-azure/src/artifacts.rs
readonly TESTS=crates/tahiti-azure/tests/artifacts.rs
readonly ADR=docs/adr/051-azure-artifact-publication.md

fail() {
  printf 'artifact store contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The three boundaries that had only memory implementations have Azure ones.
assert_contains "${SRC}" 'impl ArtifactQuarantine for BlobArtifactQuarantine'
assert_contains "${SRC}" 'impl ArtifactScanner for DefenderScanner'
assert_contains "${SRC}" 'impl ArtifactStore for BlobArtifactStore'
# Only Defender's two verdicts decide; the verdict must be about the staged
# bytes at an unchanged entity tag.
assert_contains "${SRC}" 'pub const DEFENDER_CLEAN: &str = "No threats found";'
assert_contains "${SRC}" 'pub const DEFENDER_MALICIOUS: &str = "Malicious";'
assert_contains "${SRC}" 'Some(_other) => return Err(AzureError::unavailable())'
assert_contains "${SRC}" 'current == etag'
assert_contains "${TESTS}" 'fn a_blob_replaced_while_the_scanner_waits_is_refused'
assert_contains "${TESTS}" 'fn an_inconclusive_verdict_is_no_verdict'
# The object is written before the receipt, and every write is create-only.
if grep -F 'Precondition::Matches' "${ROOT_DIR}/${SRC}" | grep -q .; then
  fail 'an artifact blob can be overwritten'
fi
assert_contains "${TESTS}" 'fn a_receipt_or_object_written_by_another_party_is_never_trusted'
# Receipts are validated before use, and their schema is pinned.
assert_contains crates/tahiti-artifacts/src/model.rs '#[serde(try_from = "StoredArtifact")]'
assert_contains crates/tahiti-artifacts/src/model.rs 'fn a_published_artifact_round_trips_and_its_schema_is_stable'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"; then
  fail 'the artifact adapters write to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-ARTIFACT-001", "category": "artifact-store-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-ARTIFACT-001` |'
assert_contains docs/configuration.md '## Artifacts'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains .github/workflows/ci.yml './tests/artifact_store_contract.sh'

# A live run with Defender for Storage passed and was torn down, and the
# least-privilege tag-read role is documented.
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-artifact-publication.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"result": "MalwareDetected"'
assert_contains "${EVIDENCE}" '"defender_disabled_on_account": true'
assert_contains "${ADR}" "${EVIDENCE}"
assert_contains docs/configuration.md 'blobs/tags/read'

printf 'artifact store contract passed\n'
