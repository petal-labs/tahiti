#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-oci/src
readonly TESTS=crates/tahiti-oci/tests/oci_source.rs
readonly ADR=docs/adr/055-oci-attestation-source.md

fail() {
  printf 'oci attestation source contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/source.rs" "${SRC}/document.rs" "${SRC}/config.rs" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The source that had only test implementations is real.
assert_contains "${SRC}/source.rs" 'impl AttestationSource for OciAttestationSource'
# Admission's own bounds apply before anything is downloaded.
assert_contains "${SRC}/source.rs" 'document::attestation_manifests(&answer, MAX_ATTESTATIONS)?'
assert_contains "${SRC}/source.rs" 'document::envelope_layer(&manifest, &bytes, digest, MAX_ATTESTATION_BYTES)?'
# Every manifest and blob is checked against its digest.
assert_contains "${SRC}/document.rs" 'sha256(bytes) == self.digest'
assert_contains "${SRC}/source.rs" 'layer.verify(&body)?;'
# Pull tokens are scoped to one repository, and redirects are allowlisted.
assert_contains "${SRC}/source.rs" '&format!("repository:{repository}:pull")'
assert_contains "${SRC}/source.rs" '!self.config.blob_host_allowed(host)'
assert_contains "${SRC}/config.rs" 'pub const ACR_SCOPE: &str = "https://containerregistry.azure.net/.default";'
assert_contains "${SRC}/config.rs" 'pub const DSSE_ARTIFACT_TYPE: &str = "application/vnd.dsse.envelope.v1+json";'
assert_contains "${TESTS}" 'fn an_approved_image_is_admitted_through_its_oci_referrers'
assert_contains "${TESTS}" 'fn blob_redirects_reach_only_allowed_hosts_and_never_carry_the_credential'
assert_contains "${TESTS}" 'fn tampered_or_misfiled_content_fails_the_whole_fetch'
assert_contains "${TESTS}" 'fn malformed_oversized_and_paged_answers_fail_closed'
# The admission contract is the supply-chain tests' own.
assert_contains "${TESTS}" '#[path = "../../tahiti-supply-chain/tests/support/mod.rs"]'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"/{config,document,source,lib}.rs; then
  fail 'the OCI attestation source writes to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-REGISTRY-001", "category": "registry-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-REGISTRY-001` |'
assert_contains docs/configuration.md 'OciConfig::new(registry, entra)'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains docs/adr/044-image-supply-chain-admission.md 'ADR-055'
assert_contains .github/workflows/ci.yml './tests/oci_source_contract.sh'

# A live run against a real registry passed and was torn down.
readonly EVIDENCE=runtime/evidence/oci-2026-11-21-acr-attestation-source.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"envelopes_match_their_digests": true'
assert_contains "${EVIDENCE}" '"admitted": true'
assert_contains "${EVIDENCE}" '"resource_group_deleted": true'
assert_contains "${EVIDENCE}" '"listening_ports": 0'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'oci attestation source contract passed\n'
