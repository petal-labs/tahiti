#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly CRATE="crates/tahiti-supply-chain"

fail() {
  printf 'Supply-chain contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${CRATE}/src/admission.rs" "${CRATE}/src/attestation.rs" "${CRATE}/src/policy.rs" \
  "${CRATE}/src/reference.rs" "${CRATE}/src/driver.rs" "${CRATE}/tests/image_admission.rs" \
  "${CRATE}/tests/admitted_driver.rs" scripts/install-supply-chain-tools.sh scripts/supply-chain-evidence.sh \
  docs/adr/044-image-supply-chain-admission.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Admission gates every create; status and destroy pass through.
grep -A1 'self.admit(spec, cancellation).await?;' "${ROOT_DIR}/${CRATE}/src/driver.rs" |
  grep -Fq 'self.inner.create(authorization, spec, cancellation).await' ||
  fail 'create is not admitted before the driver acts'
# Every create path, leased and with a workspace mount included, admits
# first: one admission per create method.
creates="$(grep -cE '^    fn create(_leased(_with_workspace)?)?<' "${ROOT_DIR}/${CRATE}/src/driver.rs")"
admissions="$(grep -c 'self.admit(spec, cancellation).await?;' "${ROOT_DIR}/${CRATE}/src/driver.rs")"
[[ "${creates}" -ge 3 && "${admissions}" == "${creates}" ]] ||
  fail 'every create path must be admitted'
# Signatures are verified strictly, and the trust policy is versioned.
assert_contains "${CRATE}/src/attestation.rs" 'key.verify_strict(&signed'
assert_contains "${CRATE}/src/policy.rs" 'pub const TRUST_POLICY_VERSION: u16 = 1;'
assert_contains "${CRATE}/src/error.rs" 'pub const ADMISSION_ERROR_VERSION: u16 = 1;'

# Evidence tools are pinned, and the Trivy archive is checksum-verified.
assert_contains scripts/install-supply-chain-tools.sh 'readonly CARGO_CYCLONEDX_VERSION=0.5.9'
assert_contains scripts/install-supply-chain-tools.sh 'readonly CYCLONEDX_GOMOD_VERSION=v1.12.0'
assert_contains scripts/install-supply-chain-tools.sh 'readonly TRIVY_VERSION=0.76.2'
assert_contains scripts/install-supply-chain-tools.sh 'sha256sum --check'
assert_contains scripts/supply-chain-evidence.sh '--ignore-unfixed --exit-code 1'
assert_contains scripts/supply-chain-evidence.sh 'the output directory must be outside the repository'

assert_contains .github/workflows/ci.yml 'name: Supply-chain evidence'
assert_contains .github/workflows/ci.yml 'name: Supply-chain signed provenance'
assert_contains .github/workflows/ci.yml 'cargo build --quiet --locked --release -p tahiti-supply-chain --bin tahiti-provenance'
# The signing step runs only the prebuilt tool: nothing compiles while the
# key is in the environment.
grep -A6 'TAHITI_PROVENANCE_SIGNING_KEY: ' "${ROOT_DIR}/.github/workflows/ci.yml" | grep -Eq 'cargo|rustc|make ' &&
  fail 'code is compiled while the signing key is in the environment'
assert_contains .github/workflows/ci.yml 'security/provenance/ci-signing-key.json'
[[ -f "${ROOT_DIR}/security/provenance/ci-signing-key.json" ]] || fail 'missing the committed CI provenance key'
grep -Fq '"builder_id": "https://github.com/petal-labs/tahiti/.github/workflows/ci.yml@refs/heads/main"' \
  "${ROOT_DIR}/security/provenance/ci-signing-key.json" || fail 'the CI provenance key is not bound to main'
if grep -Eq 'attest-build-provenance|attest-sbom' "${ROOT_DIR}/.github/workflows/ci.yml"; then
  fail 'GitHub attestations are unavailable for this repository'
fi
for test_name in \
  signed_evidence_verifies_against_the_committed_key \
  tampered_substituted_or_extra_evidence_fails_verification \
  the_wrong_key_or_builder_is_refused \
  signing_refuses_evidence_that_does_not_match_its_manifest \
  keys_contexts_and_trust_are_strictly_validated; do
  grep -Fq "fn ${test_name}()" "${ROOT_DIR}/${CRATE}/tests/provenance.rs" || fail "missing test ${test_name}"
done
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
assert_contains .github/workflows/ci.yml './tests/supply_chain_contract.sh'
assert_contains README.md './tests/supply_chain_contract.sh'
assert_contains README.md 'docs/adr/044-image-supply-chain-admission.md'

for test_name in \
  an_approved_signed_digest_is_admitted_and_audited \
  mutable_tags_and_malformed_references_are_rejected \
  unsigned_untrusted_and_mismatched_attestations_are_rejected \
  missing_provenance_sbom_or_scan_is_rejected \
  prohibited_critical_vulnerabilities_are_rejected_unless_waived \
  revocation_and_policy_updates_take_effect_and_cannot_roll_back \
  policies_are_versioned_strict_and_bounded \
  attestation_inputs_are_bounded \
  errors_and_audit_are_versioned_redacted_and_fail_closed \
  concurrent_admissions_each_see_one_policy_revision \
  an_approved_signed_digest_starts_through_the_driver \
  a_rejected_image_never_reaches_the_driver \
  unavailable_attestations_and_cancellation_fail_closed \
  revocation_never_blocks_status_or_cleanup; do
  grep -Fq "fn ${test_name}()" "${ROOT_DIR}/${CRATE}"/tests/*.rs || fail "missing test ${test_name}"
done

printf 'Supply-chain contract passed.\n'
