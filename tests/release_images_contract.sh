#!/usr/bin/env bash
# Release images are built reproducibly, pinned by digest, and published only
# with signed provenance, an SBOM, and a scan that admission accepts under the
# release trust policy (ADR-061).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SCRIPT=scripts/release-images.sh
readonly KEY=security/release/release-signing-key.json
readonly CI_KEY=security/provenance/ci-signing-key.json
readonly RELEASE_RS=crates/tahiti-supply-chain/src/release.rs
readonly ADR=docs/adr/061-release-images-and-go-module.md
readonly EVIDENCE=runtime/evidence/local-2026-11-23-release-images.json

fail() {
  printf 'release images contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SCRIPT}" "${KEY}" "${RELEASE_RS}" "${ADR}" "${EVIDENCE}" \
  crates/tahiti-supply-chain/tests/release_images.rs tests/go_module_release_contract.sh; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done
[[ -x "${ROOT_DIR}/${SCRIPT}" ]] || fail "${SCRIPT} is not executable"

# Every tool the release runs is a container image pinned by version and digest.
for tool in BUILDKIT_IMAGE TRIVY_IMAGE ORAS_IMAGE; do
  grep -Eq "^readonly ${tool}='[a-z0-9./-]+:v?[0-9][0-9.]*@sha256:[0-9a-f]{64}'$" "${ROOT_DIR}/${SCRIPT}" ||
    fail "${tool} is not pinned by version and digest"
done
# The release images build from digest-pinned bases only.
for containerfile in deploy/images/tahiti/Containerfile deploy/images/guest/Containerfile; do
  if grep -E '^FROM ' "${ROOT_DIR}/${containerfile}" | grep -Evq '@sha256:[0-9a-f]{64}( AS [a-z]+)?$'; then
    fail "${containerfile} has a base image that is not pinned by digest"
  fi
done

# The service runs on distroless, with no shell or Debian critical finding
# (ADR-061); the guest keeps Debian for the workload images built from it.
assert_contains deploy/images/tahiti/Containerfile 'FROM gcr.io/distroless/cc-debian12:nonroot@sha256:'
# A waiver is explicit, per image, and bound to the digest the run built.
assert_contains "${SCRIPT}" 'parse_waivers "$@"'
assert_contains "${SCRIPT}" 'names an image this run does not attest'

# Reproducible: committed source only, clean builds, fixed timestamps, and the
# two builds must agree before anything is attested.
for needle in \
  'git -C "${ROOT_DIR}" archive' \
  'status --porcelain --untracked-files=no' \
  '--no-cache' \
  '--provenance=false --sbom=false' \
  'SOURCE_DATE_EPOCH=${epoch}' \
  'rewrite-timestamp=true' \
  'two clean builds differ' \
  'cargo build --quiet --locked --release'; do
  assert_contains "${SCRIPT}" "${needle}"
done
# Published only with attestations read back and admitted from the registry.
for needle in 'attest-image' 'discover --format json' 'admit-image' \
  'fewer than three attestations' 'the scanned layout is not'; do
  assert_contains "${SCRIPT}" "${needle}"
done
# No function's failure can be swallowed by a command substitution.
if grep -Eq '\$\((attest_layout|build_reproducibly|build_signer|export_source|oras|trivy) ' \
  "${ROOT_DIR}/${SCRIPT}"; then
  fail "${SCRIPT} runs a function inside a command substitution"
fi
# Plain HTTP is for a localhost registry only; nothing skips TLS checks.
if grep -Eq -- '--insecure|--tls-verify=false|skip-tls' "${ROOT_DIR}/${SCRIPT}"; then
  fail "${SCRIPT} skips TLS verification"
fi
assert_contains "${SCRIPT}" 'plain_http "${registry}"'
# The seed is read from an owner-only file, never passed on a command line.
assert_contains "${SCRIPT}" 'TAHITI_RELEASE_SIGNING_KEY_FILE'
if grep -Eq 'TAHITI_RELEASE_SIGNING_KEY([^_]|$)' "${ROOT_DIR}/${SCRIPT}"; then
  fail "${SCRIPT} takes the release seed from the environment"
fi

# The release key is committed as a public key only, for the release builder
# only, and is not the CI evidence key.
jq -e --arg builder "$(sed -n 's/^    "\(https:\/\/github.com\/petal-labs\/tahiti\/scripts\/release-images.sh@v1\)";$/\1/p' "${ROOT_DIR}/${RELEASE_RS}")" \
  '.version == 1 and .key_id == "tahiti-release" and .builder_id == $builder
   and (.public_key | test("^[0-9a-f]{64}$")) and (keys == ["builder_id", "key_id", "public_key", "version"])' \
  "${ROOT_DIR}/${KEY}" >/dev/null || fail "${KEY} is not the release builder's public key"
[[ "$(jq -r .public_key "${ROOT_DIR}/${KEY}")" != "$(jq -r .public_key "${ROOT_DIR}/${CI_KEY}")" ]] ||
  fail 'the release key must not be the CI evidence key'
[[ "$(find "${ROOT_DIR}/security/release" -type f | wc -l | tr -d ' ')" == 1 ]] ||
  fail 'security/release holds something other than the public key'

# The recorded end-to-end release passed every check.
jq -e '.passed == true and ([.checks[] | select(.outcome != "passed")] | length == 0)' \
  "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'the recorded release did not pass'
for check in reproducible_build admitted_from_registry cosign_verifies_by_key \
  unsigned_refused tag_refused revoked_refused; do
  jq -e --arg check "${check}" '[.checks[].check] | index($check) != null' \
    "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail "the recorded release did not check ${check}"
done

assert_contains "${ADR}" 'Status: Accepted'
assert_contains README.md './tests/release_images_contract.sh'
assert_contains README.md './tests/go_module_release_contract.sh'
assert_contains .github/workflows/ci.yml './tests/release_images_contract.sh'
assert_contains .github/workflows/ci.yml './tests/go_module_release_contract.sh'

printf 'release images contract passed\n'
