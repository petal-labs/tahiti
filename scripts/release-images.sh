#!/usr/bin/env bash
# Builds, publishes, and attests Tahiti's release images (ADR-061).
#
#   release-images.sh release <registry> <policy-revision> <out-dir> [--waive <image>:<vulnerability>@<YYYY-MM-DD>]...
#   release-images.sh attest <image@sha256:...> <commit> <policy-revision> <out-dir> [--waive ...]...
#
# `release` builds the service image (deploy/images/tahiti) and the guest image
# (deploy/images/guest) from a clean checkout of HEAD. Each image is built twice
# from scratch, once to an OCI layout and once pushed to <registry>, and is
# attested only when both builds have the same digest. Each pushed image then
# gets three signed DSSE referrers: SLSA provenance, a CycloneDX SBOM, and a
# Trivy vulnerability scan. They are read back from the registry and admitted
# under the release trust policy before the release counts.
#
# `attest` rescans an image already published at <commit> and attaches a
# freshly signed set, for when its scan nears the policy's maximum age.
#
# The release policy waives nothing unless the operator says so: each
# `--waive tahiti-guest:CVE-2023-45853@2026-12-31` admits that one finding,
# for that image's digest only, until the start of that date (UTC), at most
# 90 days away. The waivers are recorded in trust-policy.json and
# release.json.
#
# Environment:
#   TAHITI_RELEASE_SIGNING_KEY_FILE  The release seed, an owner-only file. Required.
#   TAHITI_RELEASE_PLATFORM          The image platform. Default: linux/amd64.
#   TAHITI_REGISTRY_USERNAME         Registry credentials for attaching referrers,
#   TAHITI_REGISTRY_PASSWORD         such as `az acr login --expose-token` output.
#
# Pushes use the Docker client's own credentials (`docker login`). A localhost
# registry is reached over plain HTTP; every other registry needs TLS.
# Requires docker with buildx, git, jq, and cargo. Runs on Bash 3.2 and later.
#
# No function runs inside a command substitution, where `set -e` does not
# apply: functions return results in variables and files instead.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

# Tool images, pinned by digest. Changing one is a reviewed change.
readonly BUILDKIT_IMAGE='docker.io/moby/buildkit:v0.26.2@sha256:de10faf919fc71ba4eb1dd7bd6449566d012b0c9436b1c61bfee21d621b009aa'
readonly TRIVY_IMAGE='docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb'
readonly ORAS_IMAGE='ghcr.io/oras-project/oras:v1.3.0@sha256:6ce045ce069a89934d6666b8b49f9c4c0145201bd6de6dbe2aee267814c55468'
readonly DSSE_TYPE='application/vnd.dsse.envelope.v1+json'
readonly RELEASE_KEY="${ROOT_DIR}/security/release/release-signing-key.json"
readonly PLATFORM="${TAHITI_RELEASE_PLATFORM:-linux/amd64}"

fail() {
  printf 'release-images: %s\n' "$1" >&2
  exit 1
}

usage() {
  fail "usage: $0 release <registry> <policy-revision> <out-dir> [--waive <image>:<vulnerability>@<YYYY-MM-DD>]... | attest <image@sha256:...> <commit> <policy-revision> <out-dir> [--waive ...]..."
}

for tool in docker git jq cargo; do
  command -v "${tool}" >/dev/null || fail "missing ${tool}"
done
docker buildx version >/dev/null 2>&1 || fail 'missing docker buildx'
[[ -n "${TAHITI_RELEASE_SIGNING_KEY_FILE:-}" ]] || fail 'TAHITI_RELEASE_SIGNING_KEY_FILE is not set'
[[ "${PLATFORM}" =~ ^linux/(amd64|arm64)$ ]] || fail 'TAHITI_RELEASE_PLATFORM must be linux/amd64 or linux/arm64'

valid_registry() {
  [[ "$1" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)*$ ]]
}

valid_revision() {
  [[ "$1" =~ ^[1-9][0-9]{0,18}$ ]]
}

plain_http() {
  [[ "$1" == localhost || "$1" == localhost:* || "$1" == localhost/* ]]
}

# The work directory (mode 700) holds the source, layouts, and intermediates,
# and the registry credential while the script runs. It is deleted on exit.
WORK="$(mktemp -d)"
readonly WORK
BUILDER=''
SIGNER=''
BUILT_DIGEST=''
WAIVERS=()
cleanup() {
  if [[ -n "${BUILDER}" ]]; then
    docker buildx rm --force "${BUILDER}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK}"
}
trap cleanup EXIT

# Reads `--waive <image>:<vulnerability>@<YYYY-MM-DD>` options into WAIVERS.
parse_waivers() {
  while [[ $# -gt 0 ]]; do
    [[ "$1" == --waive && $# -ge 2 ]] || usage
    [[ "$2" =~ ^(tahiti|tahiti-guest):[A-Za-z0-9._:-]{1,64}@[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
      fail "invalid waiver $2: use <tahiti|tahiti-guest>:<vulnerability>@<YYYY-MM-DD>"
    WAIVERS+=("$2")
    shift 2
  done
}

# Writes the release trust policy, binding each waiver to the digest this
# run built or attested for its image (SERVICE_DIGEST, GUEST_DIGEST).
write_policy() {
  local registry="$1" revision="$2" out="$3"
  local specs=() waiver name digest
  if [[ "${#WAIVERS[@]}" -gt 0 ]]; then
    for waiver in "${WAIVERS[@]}"; do
      name="${waiver%%:*}"
      case "${name}" in
        tahiti) digest="${SERVICE_DIGEST}" ;;
        tahiti-guest) digest="${GUEST_DIGEST}" ;;
      esac
      [[ -n "${digest}" ]] || fail "the waiver ${waiver} names an image this run does not attest"
      specs+=("${registry}/${name}@${digest}=${waiver#*:}")
    done
  fi
  if [[ "${#specs[@]}" -gt 0 ]]; then
    "${SIGNER}" release-policy "${RELEASE_KEY}" "${registry}" "${revision}" \
      "${out}/trust-policy.json" "${specs[@]}" >&2
  else
    "${SIGNER}" release-policy "${RELEASE_KEY}" "${registry}" "${revision}" \
      "${out}/trust-policy.json" >&2
  fi
}

# Exports a commit's tracked files: nothing else in the checkout reaches the
# build or the signer.
export_source() {
  mkdir -p "${WORK}/source"
  git -C "${ROOT_DIR}" archive --format=tar "$1" | tar -x -C "${WORK}/source"
}

# Builds the signer from the commit being released, so the code that signs
# is the code under review.
build_signer() {
  CARGO_TARGET_DIR="${WORK}/target" cargo build --quiet --locked --release \
    --manifest-path "${WORK}/source/Cargo.toml" -p tahiti-supply-chain --bin tahiti-provenance
  SIGNER="${WORK}/target/release/tahiti-provenance"
}

# Writes the registry credential to a Docker config file in the work
# directory. Only shell builtins see the password, so it never appears in a
# process's arguments.
write_registry_config() {
  local host="${1%%/*}" auth
  [[ -n "${TAHITI_REGISTRY_PASSWORD:-}" ]] || fail 'TAHITI_REGISTRY_PASSWORD is not set'
  [[ -f "${WORK}/auth/config.json" ]] && return 0
  auth="$(printf '%s:%s' "${TAHITI_REGISTRY_USERNAME}" "${TAHITI_REGISTRY_PASSWORD}" | base64 | tr -d '\n')"
  (
    umask 077
    mkdir -p "${WORK}/auth"
    printf '{"auths":{"%s":{"auth":"%s"}}}\n' "${host}" "${auth}" >"${WORK}/auth/config.json"
  )
}

# Runs ORAS against the registry, with the credential file when one is given.
oras() {
  local registry="$1" command="$2"
  shift 2
  local flags=(--network host -v "${WORK}:/work" -w /work)
  if [[ -n "${TAHITI_REGISTRY_USERNAME:-}" ]]; then
    write_registry_config "${registry}"
    flags+=(-v "${WORK}/auth:/auth:ro" -e DOCKER_CONFIG=/auth)
  fi
  local options=()
  if plain_http "${registry}"; then
    if [[ "${command}" == copy ]]; then
      options+=(--from-plain-http)
    else
      options+=(--plain-http)
    fi
  fi
  docker run --rm "${flags[@]}" "${ORAS_IMAGE}" "${command}" ${options[@]+"${options[@]}"} "$@"
}

trivy() {
  docker run --rm -v "${WORK}:/work" -v tahiti-release-trivy-cache:/root/.cache/trivy \
    "${TRIVY_IMAGE}" "$@"
}

# Scans the image's OCI layout, signs its attestations, attaches them, reads
# them back from the registry, and admits the image under the release
# policy. Records the result in ${WORK}/<name>.release.json.
attest_layout() {
  local registry="$1" name="$2" digest="$3" commit="$4" policy="$5" out="$6"
  local image="${registry}/${name}@${digest}" layout="${name}-layout"
  # The layout must hold exactly the image being attested.
  [[ "$(jq -r '.manifests | length' "${WORK}/${layout}/index.json")" == 1 ]] ||
    fail "${name}: the scanned layout holds more than one image"
  [[ "$(jq -r '.manifests[0].digest' "${WORK}/${layout}/index.json")" == "${digest}" ]] ||
    fail "${name}: the scanned layout is not ${digest}"
  trivy image --quiet --input "/work/${layout}" --format cyclonedx --output "/work/${name}.cdx.json"
  trivy image --quiet --input "/work/${layout}" --scanners vuln --format json \
    --output "/work/${name}.trivy.json"
  local scanned_at
  scanned_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # Keep the reports even if admission refuses, so the operator sees why.
  mkdir -p "${out}/${name}"
  cp "${WORK}/${name}.cdx.json" "${WORK}/${name}.trivy.json" "${out}/${name}/"
  jq -r '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL") | .VulnerabilityID]
    | unique | if length > 0 then "critical findings: " + join(", ") else empty end' \
    "${WORK}/${name}.trivy.json" | sed "s/^/${name}: /" >&2
  "${SIGNER}" attest-image "${image}" "${commit}" "${WORK}/${name}.cdx.json" \
    "${WORK}/${name}.trivy.json" "${scanned_at}" "${RELEASE_KEY}" "${policy}" \
    "${WORK}/${name}-attestations" >&2

  local kind
  for kind in provenance sbom scan; do
    oras "${registry}" attach --artifact-type "${DSSE_TYPE}" "${image}" \
      "${name}-attestations/${kind}.dsse.json:${DSSE_TYPE}" >/dev/null
  done

  # Read back exactly what the registry serves, as the cluster will.
  oras "${registry}" discover --format json --artifact-type "${DSSE_TYPE}" "${image}" \
    >"${WORK}/${name}.referrers.json"
  jq -r '(.referrers // .manifests // [])[].digest' "${WORK}/${name}.referrers.json" \
    >"${WORK}/${name}.referrer-digests"
  local referrer index=0 envelope envelopes=()
  while IFS= read -r referrer; do
    oras "${registry}" pull --output "${name}-fetched/${index}" \
      "${registry}/${name}@${referrer}" >/dev/null
    # ORAS restores each file under the path it was attached with.
    find "${WORK}/${name}-fetched/${index}" -type f -name '*.json' >"${WORK}/${name}.pulled"
    [[ "$(wc -l <"${WORK}/${name}.pulled" | tr -d ' ')" == 1 ]] ||
      fail "${name}: referrer ${referrer} does not hold exactly one envelope"
    while IFS= read -r envelope; do
      envelopes+=("${envelope}")
    done <"${WORK}/${name}.pulled"
    index=$((index + 1))
  done <"${WORK}/${name}.referrer-digests"
  [[ "${#envelopes[@]}" -ge 3 ]] || fail "${name}: the registry serves fewer than three attestations"
  "${SIGNER}" admit-image "${image}" "${policy}" "${envelopes[@]}" >&2

  cp "${WORK}/${name}-attestations/"*.dsse.json "${out}/${name}/"
  jq -n --arg name "${name}" --arg image "${image}" --arg scanned_at "${scanned_at}" \
    --rawfile referrers "${WORK}/${name}.referrer-digests" \
    '{name: $name, image: $image, scanned_at: $scanned_at,
      attestations: ($referrers | split("\n") | map(select(length > 0)))}' \
    >"${WORK}/${name}.release.json"
}

# Builds one image from scratch to an OCI layout, then again from scratch
# and pushes it. Sets BUILT_DIGEST only when the two builds agree.
build_reproducibly() {
  local registry="$1" name="$2" containerfile="$3" epoch="$4" commit="$5"
  local common=(
    --builder "${BUILDER}" --platform "${PLATFORM}" --no-cache
    --provenance=false --sbom=false
    --build-arg "SOURCE_DATE_EPOCH=${epoch}"
    --file "${WORK}/source/${containerfile}"
  )
  docker buildx build "${common[@]}" --quiet \
    --output "type=oci,dest=${WORK}/${name}.oci.tar,rewrite-timestamp=true" \
    --metadata-file "${WORK}/${name}.archive.json" "${WORK}/source" >/dev/null
  mkdir -p "${WORK}/${name}-layout"
  tar -x -C "${WORK}/${name}-layout" -f "${WORK}/${name}.oci.tar"
  local push="type=image,name=${registry}/${name}:${commit},push=true,oci-mediatypes=true,rewrite-timestamp=true"
  if plain_http "${registry}"; then
    push+=',registry.insecure=true'
  fi
  docker buildx build "${common[@]}" --quiet --output "${push}" \
    --metadata-file "${WORK}/${name}.push.json" "${WORK}/source" >/dev/null
  local archived pushed
  archived="$(jq -r '."containerimage.digest"' "${WORK}/${name}.archive.json")"
  pushed="$(jq -r '."containerimage.digest"' "${WORK}/${name}.push.json")"
  [[ "${archived}" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "${name}: the build reported no digest"
  [[ "${archived}" == "${pushed}" ]] ||
    fail "${name}: two clean builds differ (${archived} and ${pushed}); the pushed image is not attested"
  BUILT_DIGEST="${pushed}"
}

release() {
  local registry="$1" revision="$2" out="$3"
  shift 3
  parse_waivers "$@"
  valid_registry "${registry}" || fail 'the registry must be a lowercase host[:port][/path]'
  valid_revision "${revision}" || fail 'the policy revision must be a positive integer'
  [[ ! -e "${out}" ]] || fail "${out} already exists"
  [[ -z "$(git -C "${ROOT_DIR}" status --porcelain --untracked-files=no)" ]] ||
    fail 'the checkout has uncommitted changes; release from a clean commit'
  local commit epoch
  commit="$(git -C "${ROOT_DIR}" rev-parse HEAD)"
  epoch="$(git -C "${ROOT_DIR}" log -1 --format=%ct HEAD)"
  export_source "${commit}"
  build_signer
  mkdir -p "${out}"

  BUILDER="tahiti-release-$$"
  docker buildx create --name "${BUILDER}" --driver docker-container \
    --driver-opt "image=${BUILDKIT_IMAGE}" --driver-opt network=host >/dev/null
  # Build both first: the policy binds each waiver to a built digest.
  build_reproducibly "${registry}" tahiti deploy/images/tahiti/Containerfile "${epoch}" "${commit}"
  SERVICE_DIGEST="${BUILT_DIGEST}"
  build_reproducibly "${registry}" tahiti-guest deploy/images/guest/Containerfile "${epoch}" "${commit}"
  GUEST_DIGEST="${BUILT_DIGEST}"
  write_policy "${registry}" "${revision}" "${out}"
  attest_layout "${registry}" tahiti "${SERVICE_DIGEST}" "${commit}" "${out}/trust-policy.json" "${out}"
  attest_layout "${registry}" tahiti-guest "${GUEST_DIGEST}" "${commit}" \
    "${out}/trust-policy.json" "${out}"
  jq -s --arg commit "${commit}" --arg epoch "${epoch}" \
    --arg platform "${PLATFORM}" --arg registry "${registry}" --argjson revision "${revision}" \
    --arg buildkit "${BUILDKIT_IMAGE}" --arg trivy "${TRIVY_IMAGE}" --arg oras "${ORAS_IMAGE}" \
    --slurpfile policy "${out}/trust-policy.json" \
    '{version: 1, commit: $commit, source_date_epoch: ($epoch | tonumber), platform: $platform,
      registry: $registry, policy_revision: $revision, images: .,
      waivers: $policy[0].vulnerability_waivers,
      tools: {buildkit: $buildkit, trivy: $trivy, oras: $oras}}' \
    "${WORK}/tahiti.release.json" "${WORK}/tahiti-guest.release.json" >"${out}/release.json"
  jq -r '.images[] | "released \(.image)"' "${out}/release.json"
}

attest() {
  local image="$1" commit="$2" revision="$3" out="$4"
  shift 4
  parse_waivers "$@"
  [[ "${image}" =~ ^(.+)/(tahiti|tahiti-guest)@(sha256:[0-9a-f]{64})$ ]] ||
    fail 'the image must be <registry>/tahiti or <registry>/tahiti-guest, by digest'
  local registry="${BASH_REMATCH[1]}" name="${BASH_REMATCH[2]}" digest="${BASH_REMATCH[3]}"
  valid_registry "${registry}" || fail 'the registry must be a lowercase host[:port][/path]'
  [[ "${commit}" =~ ^[0-9a-f]{40}$ ]] || fail 'the commit must be 40 lowercase hex characters'
  valid_revision "${revision}" || fail 'the policy revision must be a positive integer'
  [[ ! -e "${out}" ]] || fail "${out} already exists"
  export_source "${commit}"
  build_signer
  mkdir -p "${out}"
  case "${name}" in
    tahiti) SERVICE_DIGEST="${digest}" ;;
    tahiti-guest) GUEST_DIGEST="${digest}" ;;
  esac
  write_policy "${registry}" "${revision}" "${out}"
  # Scan the published bytes: copy the image by digest into an OCI layout.
  oras "${registry}" copy --to-oci-layout "${image}" "${name}-layout:scan" >/dev/null
  attest_layout "${registry}" "${name}" "${digest}" "${commit}" "${out}/trust-policy.json" "${out}"
  jq . "${WORK}/${name}.release.json" >"${out}/attestation.json"
  jq -r '"attested \(.image)"' "${out}/attestation.json"
}

SERVICE_DIGEST=''
GUEST_DIGEST=''
case "${1:-}" in
  release) [[ $# -ge 4 ]] || usage; shift; release "$@" ;;
  attest) [[ $# -ge 5 ]] || usage; shift; attest "$@" ;;
  *) usage ;;
esac
