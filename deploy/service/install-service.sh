#!/usr/bin/env bash
# Installs the tahiti control-plane service. See docs/install.md.
#
#   install-service.sh <exact-kube-context> <image@sha256:...> <state-node> <workload-identity-client-id>
#
# Before running it, apply namespace.yaml and sandbox-namespace.yaml, then
# create in tahiti-system:
# - Secret tahiti-tls with tls.crt, tls.key, and client-ca.crt;
# - ConfigMap tahiti-config with config.json;
# - ConfigMap tahiti-volumes with disk-catalog.json, key-catalog.json, and
#   roots.pem, and Secret tahiti-volume-key with record.key (ADR-057);
# - Secret tahiti-reference-key with reference.key, the deployment reference
#   key of at least 32 bytes (ADR-043).
# The client ID is the managed identity federated with the tahiti service
# account, which reads the workspace volume keys in Key Vault.
# The state node is a system node, never a sandbox node, where
# /var/lib/tahiti exists, owned by 65532:65532 with mode 0700.
set -euo pipefail

fail() {
  printf 'service installation failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 4 ]] || fail "usage: $0 <exact-kube-context> <image@sha256:...> <state-node> <workload-identity-client-id>"
readonly CONTEXT="$1" IMAGE="$2" NODE="$3" CLIENT_ID="$4"
readonly SERVICE_NAMESPACE=tahiti-system SANDBOX_NAMESPACE=tahiti-sandboxes
[[ "${IMAGE}" =~ ^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$ ]] ||
  fail 'the image must be a digest reference, never a tag'
[[ "${NODE}" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] || fail 'the state node must be a node name'
[[ "${CLIENT_ID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
  fail 'the workload identity client ID must be a lowercase GUID'
for tool in kubectl jq; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ROOT_DIR
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"

# State lives on a system node: never where sandboxes run.
node="$(kubectl get node "${NODE}" -o json)" || fail "node ${NODE} does not exist"
if jq -e '(.metadata.labels["tahiti.dev/network-baseline"] != null)
    or (.metadata.labels["katacontainers.io/kata-runtime-host"] != null)
    or any(.spec.taints[]?; .key == "tahiti.dev/sandbox")' <<<"${node}" >/dev/null; then
  fail "node ${NODE} is a sandbox node"
fi

kubectl get namespace "${SANDBOX_NAMESPACE}" -o json |
  jq -e '.metadata.labels["pod-security.kubernetes.io/enforce"] == "baseline"' >/dev/null ||
  fail "namespace ${SANDBOX_NAMESPACE} does not exist or does not enforce baseline; apply deploy/service/sandbox-namespace.yaml"
kubectl get namespace "${SERVICE_NAMESPACE}" >/dev/null || fail 'apply deploy/service/namespace.yaml first'
tls="$(kubectl -n "${SERVICE_NAMESPACE}" get secret tahiti-tls -o json)" || fail 'Secret tahiti-tls is missing'
jq -e '.data | has("tls.crt") and has("tls.key") and has("client-ca.crt")' <<<"${tls}" >/dev/null ||
  fail 'Secret tahiti-tls needs tls.crt, tls.key, and client-ca.crt'
kubectl -n "${SERVICE_NAMESPACE}" get configmap tahiti-config -o json |
  jq -e '.data | has("config.json")' >/dev/null || fail 'ConfigMap tahiti-config needs config.json'
kubectl -n "${SERVICE_NAMESPACE}" get configmap tahiti-volumes -o json |
  jq -e '.data | has("disk-catalog.json") and has("key-catalog.json") and has("roots.pem")' >/dev/null ||
  fail 'ConfigMap tahiti-volumes needs disk-catalog.json, key-catalog.json, and roots.pem'
kubectl -n "${SERVICE_NAMESPACE}" get secret tahiti-volume-key -o json |
  jq -e '.data | has("record.key")' >/dev/null || fail 'Secret tahiti-volume-key needs record.key'
kubectl -n "${SERVICE_NAMESPACE}" get secret tahiti-reference-key -o json |
  jq -e '.data | has("reference.key")' >/dev/null || fail 'Secret tahiti-reference-key needs reference.key'

sed "s|TAHITI_STATE_NODE|${NODE}|" "${ROOT_DIR}/deploy/service/state-volume.yaml" >"${work}/state-volume.yaml"
sed -e "s|TAHITI_IMAGE_DIGEST_REFERENCE|${IMAGE}|" -e "s|TAHITI_WORKLOAD_IDENTITY_CLIENT_ID|${CLIENT_ID}|" \
  "${ROOT_DIR}/deploy/service/tahiti.yaml" >"${work}/tahiti.yaml"
# Only these are placeholders: the manifest also names TAHITI_ variables.
readonly PLACEHOLDERS='TAHITI_(STATE_NODE|IMAGE_DIGEST_REFERENCE|WORKLOAD_IDENTITY_CLIENT_ID)'
if grep -Eq "${PLACEHOLDERS}" "${work}/state-volume.yaml" "${work}/tahiti.yaml"; then
  fail 'a manifest was not fully rendered'
fi
# The cluster admits only Tahiti's own Sandboxes, checksum Jobs, and
# network policies from the service's account before the account exists
# (ADR-060).
kubectl apply -f "${ROOT_DIR}/deploy/service/admission.yaml"
kubectl apply -f "${work}/state-volume.yaml"
kubectl apply -f "${work}/tahiti.yaml"
kubectl -n "${SERVICE_NAMESPACE}" rollout status deployment/tahiti --timeout=180s ||
  fail 'the service did not become ready; see kubectl -n tahiti-system logs deployment/tahiti'
printf 'tahiti service installed: %s\n' "${IMAGE}"
