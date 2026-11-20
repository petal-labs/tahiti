#!/usr/bin/env bash
# Verifies that a fresh Tahiti installation grants nothing by default. See
# docs/install.md. It reads the cluster and changes nothing.
#
#   verify-default-install.sh <exact-kube-context> <namespace> <production|development>
#
# It fails when the cluster has:
# - a runtime class Tahiti could fall back to;
# - an unattested or untainted sandbox node;
# - any other workload on a sandbox node;
# - an egress allowance, credential, or Kubernetes API entitlement in the
#   sandbox namespace;
# - in production, the gVisor development tier.
set -euo pipefail

fail() {
  printf 'default installation check failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 3 ]] || fail "usage: $0 <exact-kube-context> <namespace> <production|development>"
readonly CONTEXT="$1" NAMESPACE="$2" MODE="$3"
[[ "${MODE}" == production || "${MODE}" == development ]] || fail 'the mode must be production or development'
[[ "${NAMESPACE}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || fail 'the namespace must be a DNS label'
for tool in kubectl jq; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"

checks='[]'
pass() {
  checks="$(jq -c --arg check "$1" '. + [$check]' <<<"${checks}")"
}

# Runtimes: Kata is genuine, and nothing weaker is selectable in production.
classes="$(kubectl get runtimeclass -o json)"
[[ "$(jq -r '.items[] | select(.metadata.name == "kata-qemu") | .handler' <<<"${classes}")" == kata-qemu ]] ||
  fail 'RuntimeClass kata-qemu is missing or backed by another handler'
jq -e '.items[] | select(.metadata.name == "kata-qemu") | .overhead.podFixed.cpu and .overhead.podFixed.memory' \
  <<<"${classes}" >/dev/null || fail 'RuntimeClass kata-qemu declares no pod overhead'
if jq -e '.items[] | select(.handler == "runc")' <<<"${classes}" >/dev/null; then
  fail 'a RuntimeClass selects runc'
fi
if [[ "${MODE}" == production ]] && jq -e '.items[] | select(.handler == "runsc")' <<<"${classes}" >/dev/null; then
  fail 'the gVisor development tier is installed on a production cluster'
fi
pass runtime_classes

# Sandbox nodes: attested, tainted, Kata hosts, and running nothing else.
nodes="$(kubectl get nodes -l tahiti.dev/network-baseline=v1 -o json)"
[[ "$(jq '.items | length' <<<"${nodes}")" -ge 1 ]] || fail 'no node is attested for the network baseline'
jq -e 'all(.items[]; any(.spec.taints[]?; .key == "tahiti.dev/sandbox" and .value == "true" and .effect == "NoSchedule"))' \
  <<<"${nodes}" >/dev/null || fail 'a sandbox node is not tainted for sandboxes only'
jq -e 'all(.items[]; .metadata.labels["katacontainers.io/kata-runtime"] == "true")' <<<"${nodes}" >/dev/null ||
  fail 'a sandbox node is not a Kata host'
for node in $(jq -r '.items[].metadata.name' <<<"${nodes}"); do
  # Host-network daemons (CNI, kube-proxy, Kata installer) are expected, and
  # finished installer jobs run nothing. Any other pod there is outside the
  # sandbox boundary, and the deny-all baseline would also cut it off from
  # the API server.
  strays="$(kubectl get pods -A --field-selector "spec.nodeName=${node}" -o json |
    jq --arg ns "${NAMESPACE}" '[.items[] | select(.spec.hostNetwork != true and .metadata.namespace != $ns
      and (.status.phase == "Running" or .status.phase == "Pending"))] | length')"
  [[ "${strays}" -eq 0 ]] || fail "a non-sandbox pod runs on sandbox node ${node}"
done
pass sandbox_nodes

# The Agent Sandbox controller runs, and not on a sandbox node.
controller="$(kubectl -n agent-sandbox-system get pods -o json)"
jq -e '[.items[] | select(.status.phase == "Running")] | length >= 1' <<<"${controller}" >/dev/null ||
  fail 'the Agent Sandbox controller is not running'
for node in $(jq -r '.items[].spec.nodeName // empty' <<<"${controller}"); do
  if jq -e --arg node "${node}" '.items[] | select(.metadata.name == $node)' <<<"${nodes}" >/dev/null; then
    fail 'the Agent Sandbox controller runs on a sandbox node'
  fi
done
pass controller_placement

# The sandbox namespace: no credentials, no API entitlements, no egress.
kubectl get namespace "${NAMESPACE}" >/dev/null || fail "namespace ${NAMESPACE} does not exist"
secrets="$(kubectl -n "${NAMESPACE}" get secrets -o json | jq '.items | length')"
[[ "${secrets}" -eq 0 ]] || fail "namespace ${NAMESPACE} holds ${secrets} secret(s)"
bindings="$(
  {
    kubectl -n "${NAMESPACE}" get rolebindings -o json
    kubectl get clusterrolebindings -o json
  } | jq -s --arg ns "${NAMESPACE}" '[.[].items[] | select(any(.subjects[]?; .namespace == $ns))] | length'
)"
[[ "${bindings}" -eq 0 ]] || fail "service accounts in ${NAMESPACE} hold Kubernetes API entitlements"
policies="$(kubectl -n "${NAMESPACE}" get networkpolicies -o json)"
jq -e 'all(.items[];
    .metadata.name == "tahiti-sandbox-isolation"
    and .spec.podSelector == {matchLabels: {"app.kubernetes.io/managed-by": "tahiti"}}
    and ((.spec.policyTypes // []) | sort) == ["Egress", "Ingress"]
    and ((.spec.ingress // []) | length) == 0
    and ((.spec.egress // []) | length) == 0)' <<<"${policies}" >/dev/null ||
  fail "namespace ${NAMESPACE} has a network policy that allows traffic"
if jq -e '[.items[] | select(.spec.hostNetwork == true or any(.spec.volumes[]?; has("hostPath")) or any(.spec.containers[]; .securityContext.privileged == true))] | length > 0' \
  <(kubectl -n "${NAMESPACE}" get pods -o json) >/dev/null; then
  fail "a pod in ${NAMESPACE} has host access or privilege"
fi
pass sandbox_namespace

kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes >/dev/null || fail 'the metrics API is unavailable'
pass metrics_api

jq -cn --arg mode "${MODE}" --argjson checks "${checks}" '{schema_version: 1, mode: $mode, checks: $checks, passed: true}'
