#!/usr/bin/env bash
set -euo pipefail

readonly VERSION="v1.0.11"
readonly MANIFEST_SHA256="6c749a5b667ccc533d6ee8a593ea5a5ded37bca90fff0e9ed64c69973609e236"
readonly CONTROLLER_IMAGE="registry.k8s.io/agent-sandbox/agent-sandbox-controller@sha256:73cb162407cddf73f4cd063b02bdee2dac86aa342bbc40bd99a9f023e69b31ed"
readonly URL="https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${VERSION}/sandbox-with-extensions.yaml"

fail() { printf 'agent sandbox install failed: %s\n' "$1" >&2; exit 1; }

[[ "$#" -eq 1 ]] || fail "usage: $0 <exact-kube-context>"
readonly EXPECTED_CONTEXT="$1"
[[ "$(kubectl config current-context)" = "${EXPECTED_CONTEXT}" ]] || fail "current context does not match requested context"

manifest="$(mktemp)"
readonly manifest
trap 'rm -f "${manifest}"' EXIT
curl --fail --silent --show-error --location "${URL}" --output "${manifest}"
[[ "$(shasum -a 256 "${manifest}" | awk '{print $1}')" = "${MANIFEST_SHA256}" ]] || fail "manifest checksum mismatch"
sed -i.bak "s#registry.k8s.io/agent-sandbox/agent-sandbox-controller:${VERSION}#${CONTROLLER_IMAGE}#" "${manifest}"
rm -f "${manifest}.bak"
kubectl apply -f "${manifest}"
kubectl rollout status deployment/agent-sandbox-controller -n agent-sandbox-system --timeout=300s
kubectl create namespace tahiti-conformance --dry-run=client -o yaml | kubectl apply -f -

# Production needs Kata. gVisor is an optional development tier (ADR-005).
kubectl get runtimeclass kata-qemu >/dev/null || fail "missing RuntimeClass kata-qemu; no fallback is permitted"

printf 'installed Agent Sandbox %s for context %s\n' "${VERSION}" "${EXPECTED_CONTEXT}"
