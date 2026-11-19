#!/usr/bin/env bash
# Qualifies the Kata production profile (ADR-005) on a dedicated,
# credential-free cluster and writes one evidence record.
#
#   ./scripts/qualify-kata-profile.sh <exact-kube-context> <namespace> <probe image> <evidence.json>
#
# The probe image must be pinned by digest (the egress probe image from
# deploy/images/egress-probe). Every step must pass; the record names each
# step's outcome, the node, and the pinned versions.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Kata qualification failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 4 ]] || fail "usage: $0 <exact-kube-context> <namespace> <probe image> <evidence.json>"
readonly CONTEXT="$1" NAMESPACE="$2" PROBE_IMAGE="$3" EVIDENCE="$4"
[[ "${PROBE_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]] || fail 'the probe image must be pinned by digest'
command -v kubectl >/dev/null || fail 'kubectl is not on PATH'
command -v jq >/dev/null || fail 'jq is not on PATH'

# Work against a private kubeconfig pinned to the requested context, so the
# caller's current context can never be used by mistake or changed.
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"
[[ "$(kubectl config current-context)" == "${CONTEXT}" ]] || fail 'context pinning failed'

# 1. The production RuntimeClass exists and is really Kata.
handler="$(kubectl get runtimeclass kata-qemu -o jsonpath='{.handler}')" ||
  fail 'RuntimeClass kata-qemu is missing; no fallback is permitted'
[[ "${handler}" == kata-qemu ]] || fail "RuntimeClass kata-qemu is backed by ${handler}"
overhead="$(kubectl get runtimeclass kata-qemu -o json | jq -c '.overhead.podFixed // {}')"
node="$(kubectl get nodes -l tahiti.dev/network-baseline=v1 -o jsonpath='{.items[0].metadata.name}')"
[[ -n "${node}" ]] || fail 'no node is attested for the network baseline'
node_info="$(kubectl get node "${node}" -o json | jq -c '.status.nodeInfo | {kernelVersion, containerRuntimeVersion, kubeletVersion, osImage, architecture}')"

steps='[]'
record() {
  steps="$(jq -c --arg step "$1" --arg outcome "$2" '. + [{step: $step, outcome: $outcome}]' <<<"${steps}")"
}
run_step() {
  local name="$1"
  shift
  if "$@" >"${work}/${name}.log" 2>&1; then
    record "${name}" passed
  else
    record "${name}" failed
    printf '%s\n' "${steps}" >&2
    tail -n 40 "${work}/${name}.log" >&2
    fail "${name} failed"
  fi
}

cd "${ROOT_DIR}"
export TAHITI_LIVE_NAMESPACE="${NAMESPACE}" TAHITI_LIVE_IMAGE="${PROBE_IMAGE}" TAHITI_LIVE_PROBE_IMAGE="${PROBE_IMAGE}"

# 2. The driver's lifecycle, the deny-all network baseline, and the VM
#    boundary and runtime audit, all on Kata.
run_step live_lifecycle cargo test --quiet -p tahiti-driver-k8s --test live_cluster -- --ignored --exact sandbox_reaches_ready_and_is_destroyed
run_step live_egress cargo test --quiet -p tahiti-driver-k8s --test live_egress -- --ignored --exact kata_guest_cannot_reach_any_external_destination
run_step vm_boundary cargo test --quiet -p tahiti-driver-k8s --test kata_qualification -- --ignored --exact --nocapture \
  a_production_sandbox_runs_in_a_kata_vm_with_runtime_identity_audited
boundary="$(grep -o '{"runtime_class".*}' "${work}/vm_boundary.log" | tail -1)"
[[ -n "${boundary}" ]] || fail 'the VM boundary test recorded no observation'

# 3. The runtime conformance matrix, for kata-qemu alone.
jq --arg namespace "${NAMESPACE}" '.runtime_classes = ["kata-qemu"] | .namespace = $namespace' \
  runtime/conformance.json >"${work}/conformance.json"
run_step conformance cargo run --quiet -p tahiti-driver-k8s-spike --bin runtime-conformance -- "${work}/conformance.json"
conformance="$(jq -c . "${work}/conformance.log" 2>/dev/null || printf 'null')"

# 4. The threat-probe registry, every required probe passing.
run_step threat_probes cargo run --quiet -p tahiti-threat-harness --bin threat-harness -- security/probes.json

jq -n \
  --arg captured_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$(git rev-parse HEAD)" \
  --arg handler "${handler}" \
  --argjson overhead "${overhead}" \
  --argjson node "${node_info}" \
  --argjson boundary "${boundary}" \
  --argjson steps "${steps}" \
  --argjson conformance "${conformance}" \
  --slurpfile components runtime/components.json \
  '{schema_version: 1, captured_at: $captured_at, commit: $commit, profile: "production",
    runtime_class: {name: "kata-qemu", handler: $handler, overhead: $overhead},
    node: $node, guest: $boundary, components: $components[0],
    steps: $steps, conformance: $conformance, passed: true}' >"${EVIDENCE}"
printf 'Kata production profile qualified; evidence written to %s\n' "${EVIDENCE}"
