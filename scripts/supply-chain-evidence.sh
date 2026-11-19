#!/usr/bin/env bash
# Produces Tahiti's supply-chain evidence into an output directory outside the
# repository:
#
#   sbom/rust-<crate>.cdx.json       CycloneDX SBOM of each workspace crate
#   sbom/go-<module>.cdx.json        CycloneDX SBOM of each Go module
#   sbom/egress-probe-image.cdx.json CycloneDX SBOM of the built probe image
#   scan/egress-probe-image.json     Trivy vulnerability report for the image
#   image/egress-probe.tar           the built image, as an OCI archive
#   manifest.json                    tool versions and SHA-256 of every file
#
# It fails on a fixable critical vulnerability in the image, and on any SBOM
# that is not CycloneDX JSON. Requires cargo-cyclonedx, cyclonedx-gomod,
# trivy, docker, and jq on PATH.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly IMAGE=tahiti-egress-probe:evidence

fail() {
  printf 'supply-chain evidence failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 1 ]] || fail "usage: $0 <output directory>"
mkdir -p "$1"
OUT="$(cd "$1" && pwd)"
readonly OUT
case "${OUT}/" in
  "${ROOT_DIR}/"*) fail 'the output directory must be outside the repository' ;;
esac
for tool in cargo-cyclonedx cyclonedx-gomod trivy docker jq; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done
mkdir -p "${OUT}/sbom" "${OUT}/scan" "${OUT}/image"
cd "${ROOT_DIR}"

# Rust: one SBOM per workspace crate. cargo-cyclonedx writes beside each
# manifest, so each file is moved out at once and nothing stays in the tree.
cargo cyclonedx --quiet --format json --spec-version 1.5 --all-features --override-filename tahiti-sbom
while IFS= read -r generated; do
  crate="$(basename "$(dirname "${generated}")")"
  mv "${generated}" "${OUT}/sbom/rust-${crate}.cdx.json"
done < <(find crates -mindepth 2 -maxdepth 2 -name 'tahiti-sbom.json')
[[ -z "$(git status --porcelain --ignored -- crates | grep tahiti-sbom || true)" ]] ||
  fail 'an SBOM was left in the repository'

# Go: one SBOM per module.
for module in integrations/petalflow protocol/go; do
  name="$(tr '/' '-' <<<"${module}")"
  (cd "${module}" && cyclonedx-gomod mod -json -licenses=false -output "${OUT}/sbom/go-${name}.cdx.json" >/dev/null)
done

# The probe image: build, archive, describe, and scan.
docker build --quiet --file deploy/images/egress-probe/Containerfile --tag "${IMAGE}" . >/dev/null
docker save --output "${OUT}/image/egress-probe.tar" "${IMAGE}"
image_id="$(docker image inspect --format '{{.Id}}' "${IMAGE}")"
trivy image --quiet --input "${OUT}/image/egress-probe.tar" --format cyclonedx \
  --output "${OUT}/sbom/egress-probe-image.cdx.json"
trivy image --quiet --input "${OUT}/image/egress-probe.tar" --format json \
  --output "${OUT}/scan/egress-probe-image.json"
# Prohibited: any critical vulnerability with an available fix.
trivy image --quiet --input "${OUT}/image/egress-probe.tar" --severity CRITICAL \
  --ignore-unfixed --exit-code 1 --format table >/dev/null ||
  fail 'the probe image has a fixable critical vulnerability'

for sbom in "${OUT}"/sbom/*.cdx.json; do
  jq -e '.bomFormat == "CycloneDX" and (.specVersion | startswith("1.")) and (.components | type == "array")' \
    "${sbom}" >/dev/null || fail "$(basename "${sbom}") is not a CycloneDX SBOM"
done
rust_count="$(find "${OUT}/sbom" -name 'rust-*.cdx.json' | wc -l | tr -d ' ')"
crate_count="$(find crates -mindepth 2 -maxdepth 2 -name Cargo.toml | wc -l | tr -d ' ')"
[[ "${rust_count}" == "${crate_count}" ]] || fail "expected ${crate_count} Rust SBOMs, found ${rust_count}"

cd "${OUT}"
find sbom scan image -type f | LC_ALL=C sort | while IFS= read -r file; do
  jq -n --arg path "${file}" --arg sha256 "$(shasum -a 256 "${file}" | cut -d' ' -f1)" '{path: $path, sha256: $sha256}'
done | jq -s \
  --arg commit "$(git -C "${ROOT_DIR}" rev-parse HEAD)" \
  --arg image_id "${image_id}" \
  --arg cargo_cyclonedx "$(cargo-cyclonedx --version 2>/dev/null || cargo cyclonedx --version)" \
  --arg cyclonedx_gomod "$(cyclonedx-gomod version 2>/dev/null | head -1)" \
  --arg trivy "$(trivy --version | head -1)" \
  '{version: 1, commit: $commit, image_id: $image_id,
    tools: {cargo_cyclonedx: $cargo_cyclonedx, cyclonedx_gomod: $cyclonedx_gomod, trivy: $trivy},
    files: .}' >manifest.json
printf 'Supply-chain evidence written to %s\n' "${OUT}"
