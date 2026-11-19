#!/usr/bin/env bash
# Installs the pinned supply-chain evidence tools into a directory outside the
# repository. Every version is pinned, and the Trivy release archive is
# verified against a recorded SHA-256 checksum before it is unpacked.
set -euo pipefail

readonly CARGO_CYCLONEDX_VERSION=0.5.9
readonly CYCLONEDX_GOMOD_VERSION=v1.12.0
readonly TRIVY_VERSION=0.76.2
readonly TRIVY_LINUX_AMD64_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf

fail() {
  printf 'supply-chain tool install failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 1 ]] || fail "usage: $0 <install directory>"
readonly DEST="$1"
mkdir -p "${DEST}/bin"

cargo install cargo-cyclonedx --version "${CARGO_CYCLONEDX_VERSION}" --locked --root "${DEST}" --quiet
GOBIN="${DEST}/bin" GOFLAGS=-mod=mod go install \
  "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@${CYCLONEDX_GOMOD_VERSION}"

if [[ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]]; then
  # Only the CI platform's archive checksum is recorded; elsewhere, put a
  # Trivy ${TRIVY_VERSION} binary on PATH yourself.
  printf 'Trivy not installed: only Linux x86_64 is pinned\n' >&2
  exit 0
fi
archive="$(mktemp -d)"
trap 'rm -rf "${archive}"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --output "${archive}/trivy.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
printf '%s  %s\n' "${TRIVY_LINUX_AMD64_SHA256}" "${archive}/trivy.tar.gz" | sha256sum --check --quiet ||
  fail 'the Trivy archive does not match its pinned checksum'
tar -xzf "${archive}/trivy.tar.gz" -C "${archive}" trivy
install -m 0755 "${archive}/trivy" "${DEST}/bin/trivy"
