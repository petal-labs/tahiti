#!/usr/bin/env bash
# The Go client module is importable by code outside this repository with no
# replace directive (ADR-061). The module is published as the tag
# protocol/go/v<protocol version>. This contract builds the module zip that
# tag would serve, from the committed tree at <revision> (default HEAD), serves
# it from a local module proxy, and compiles an outside consumer against it.
#
#   go_module_release_contract.sh [revision]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly MODULE=github.com/petal-labs/tahiti/protocol/go
readonly REVISION="${1:-HEAD}"

fail() {
  printf 'Go module release contract failed: %s\n' "$1" >&2
  exit 1
}

for tool in git go; do
  command -v "${tool}" >/dev/null || fail "missing ${tool}"
done

# The module version is the protocol version, so a client tag names the
# protocol it speaks.
protocol="$(git -C "${ROOT_DIR}" show "${REVISION}:protocol/openapi.yaml" |
  awk '/^info:/ { inside = 1; next } inside && /^  version:/ { print $2; exit }')"
[[ "${protocol}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'the protocol has no semantic version'
readonly VERSION="v${protocol}"
readonly TAG="protocol/go/${VERSION}"

# The module stands alone: its own path, and no replace or local path.
gomod="$(git -C "${ROOT_DIR}" show "${REVISION}:protocol/go/go.mod")"
grep -Fxq "module ${MODULE}" <<<"${gomod}" || fail 'protocol/go names another module path'
if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' <<<"${gomod}"; then
  fail 'protocol/go/go.mod has a replace directive'
fi
# A nested go.mod would split the published module.
if git -C "${ROOT_DIR}" ls-tree -r --name-only "${REVISION}" -- protocol/go |
  grep -Ev '^protocol/go/go\.mod$' | grep -Eq '(^|/)go\.mod$'; then
  fail 'protocol/go contains a nested module'
fi
# A tag that already exists must point at a tree with this exact module.
if git -C "${ROOT_DIR}" rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  [[ "$(git -C "${ROOT_DIR}" rev-parse "${TAG}^{tree}:protocol/go" 2>/dev/null)" == \
    "$(git -C "${ROOT_DIR}" rev-parse "${REVISION}^{tree}:protocol/go")" ]] ||
    fail "${TAG} exists and names a different module tree; the next release needs a new protocol version"
fi

WORK="$(mktemp -d)"
readonly WORK
trap 'chmod -R u+w "${WORK}" 2>/dev/null; rm -rf "${WORK}"' EXIT

# Serve the module exactly as the module proxy would serve the tag.
readonly PROXY="${WORK}/proxy/${MODULE}/@v"
mkdir -p "${PROXY}"
printf '%s\n' "${VERSION}" >"${PROXY}/list"
printf '{"Version":"%s","Time":"%s"}\n' "${VERSION}" \
  "$(git -C "${ROOT_DIR}" log -1 --format=%cI "${REVISION}" | sed 's/+00:00$/Z/')" >"${PROXY}/${VERSION}.info"
printf '%s\n' "${gomod}" >"${PROXY}/${VERSION}.mod"
git -C "${ROOT_DIR}" archive --format=zip --prefix="${MODULE}@${VERSION}/" \
  --output "${PROXY}/${VERSION}.zip" "${REVISION}:protocol/go"

# An outside consumer: no replace, only the published version.
readonly CONSUMER="${WORK}/consumer"
mkdir -p "${CONSUMER}"
cat >"${CONSUMER}/go.mod" <<EOF
module example.com/tahiti-consumer

go $(cat "${ROOT_DIR}/.go-version")

require ${MODULE} ${VERSION}
EOF
cat >"${CONSUMER}/main.go" <<'EOF'
package main

import (
	"fmt"

	tahiti "github.com/petal-labs/tahiti/protocol/go"
	"github.com/petal-labs/tahiti/protocol/go/client"
)

func main() {
	var config client.Config
	_, err := client.New(config)
	fmt.Println(tahiti.ErrorCodeLeaseConflict, err != nil)
}
EOF

export GOPATH="${WORK}/gopath" GOMODCACHE="${WORK}/gopath/pkg/mod" GOFLAGS=-mod=mod GOWORK=off
export GOPROXY="file://${WORK}/proxy,https://proxy.golang.org"
# The local zip is not in the public checksum database; every other module is
# verified against it as usual.
export GONOSUMDB="${MODULE}" GOPRIVATE='' GONOPROXY=''
(
  cd "${CONSUMER}"
  go mod tidy >/dev/null
  go build ./...
  go vet ./...
) || fail "an outside module cannot build against ${MODULE}@${VERSION}"
if grep -Eq '^[[:space:]]*replace' "${CONSUMER}/go.mod"; then
  fail 'the consumer needed a replace directive'
fi
grep -Fq "${MODULE} ${VERSION}" "${CONSUMER}/go.mod" || fail 'the consumer did not resolve the release'

printf 'Go module release contract passed: %s builds outside the repository\n' "${TAG}"
