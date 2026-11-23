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
# - in production, the gVisor development tier;
# - a control-plane service that is missing, unpinned, privileged, placed on
#   a sandbox node, or entitled to more of the API than the driver needs.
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

# The sandbox namespace: no credentials but each lease's guest bundle, no API
# entitlements, and no traffic but the manager's to the guest port.
kubectl get namespace "${NAMESPACE}" >/dev/null || fail "namespace ${NAMESPACE} does not exist"
# A guest bundle holds only one guest's own short-lived certificate and key
# (ADR-012, ADR-058). Any other secret is a credential the namespace must
# not hold.
others="$(kubectl -n "${NAMESPACE}" get secrets -o json | jq '[.items[] | select((
    .type == "Opaque"
    and (.metadata.name | test("^tahiti-guest-[0-9a-f]{32}$"))
    and .metadata.labels["app.kubernetes.io/managed-by"] == "tahiti"
    and ((.data // {}) | keys) == ["bundle.json", "interception-ca.pem"]) | not)] | length')"
[[ "${others}" -eq 0 ]] || fail "namespace ${NAMESPACE} holds ${others} secret(s) that are not guest bundles"
bindings="$(
  {
    kubectl -n "${NAMESPACE}" get rolebindings -o json
    kubectl get clusterrolebindings -o json
  } | jq -s --arg ns "${NAMESPACE}" '[.[].items[] | select(any(.subjects[]?; .namespace == $ns))] | length'
)"
[[ "${bindings}" -eq 0 ]] || fail "service accounts in ${NAMESPACE} hold Kubernetes API entitlements"
policies="$(kubectl -n "${NAMESPACE}" get networkpolicies -o json)"
jq -e 'all(.items[];
    (.metadata.name == "tahiti-sandbox-isolation"
      and .spec.podSelector == {matchLabels: {"app.kubernetes.io/managed-by": "tahiti"}}
      and ((.spec.policyTypes // []) | sort) == ["Egress", "Ingress"]
      and ((.spec.ingress // []) | length) == 0
      and ((.spec.egress // []) | length) == 0)
    or (.metadata.name == "tahiti-guest-ingress"
      and .spec.podSelector == {matchLabels: {"app.kubernetes.io/managed-by": "tahiti"}}
      and .spec.policyTypes == ["Ingress"]
      and ((.spec.egress // []) | length) == 0
      and .spec.ingress == [{
        from: [{
          namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "tahiti-system"}},
          podSelector: {matchLabels: {"app.kubernetes.io/name": "tahiti"}}}],
        ports: [{protocol: "TCP", port: 7443}]}])
    or (.metadata.name == "tahiti-guest-egress"
      and .spec.podSelector == {matchLabels: {"app.kubernetes.io/managed-by": "tahiti"}}
      and .spec.policyTypes == ["Egress"]
      and ((.spec.ingress // []) | length) == 0
      and .spec.egress == [{
        to: [{
          namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "tahiti-system"}},
          podSelector: {matchLabels: {"app.kubernetes.io/name": "tahiti"}}}],
        ports: [{protocol: "TCP", port: 8444}]}]))' <<<"${policies}" >/dev/null ||
  fail "namespace ${NAMESPACE} has a network policy that allows other traffic"
# A pod mounts no secret but the guest bundle named by its own lease.
if jq -e '[.items[] | select(.spec.hostNetwork == true or any(.spec.volumes[]?; has("hostPath"))
    or any(.spec.containers[]; .securityContext.privileged == true)
    or any(.spec.volumes[]?; has("secret") and (.name != "guest-bundle"
      or (.secret.secretName | test("^tahiti-guest-[0-9a-f]{32}$") | not)))
    or any(.spec.volumes[]?; has("projected")))] | length > 0' \
  <(kubectl -n "${NAMESPACE}" get pods -o json) >/dev/null; then
  fail "a pod in ${NAMESPACE} has host access, privilege, or another secret"
fi
pass sandbox_namespace

kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes >/dev/null || fail 'the metrics API is unavailable'
pass metrics_api

# The control-plane service: one ready, digest-pinned, unprivileged replica
# on a system node, under the restricted Pod Security Standard.
readonly SERVICE_NS=tahiti-system
readonly ACCOUNT="system:serviceaccount:${SERVICE_NS}:tahiti"
kubectl get namespace "${SERVICE_NS}" -o json |
  jq -e '.metadata.labels["pod-security.kubernetes.io/enforce"] == "restricted"' >/dev/null ||
  fail "namespace ${SERVICE_NS} does not enforce the restricted Pod Security Standard"
deployment="$(kubectl -n "${SERVICE_NS}" get deployment tahiti -o json)" ||
  fail 'the tahiti service is not installed'
jq -e '.spec.replicas == 1 and .status.readyReplicas == 1 and .spec.strategy.type == "Recreate"' \
  <<<"${deployment}" >/dev/null || fail 'the tahiti service is not one ready replica'
jq -e '.spec.template.spec as $pod
    | $pod.serviceAccountName == "tahiti"
    and $pod.securityContext.runAsNonRoot == true
    and ($pod.hostNetwork // false) == false and ($pod.hostPID // false) == false
    and ($pod.hostIPC // false) == false
    and all($pod.volumes[]?; has("hostPath") | not)
    and all($pod.containers[];
      (.image | test("@sha256:[0-9a-f]{64}$"))
      and .securityContext.readOnlyRootFilesystem == true
      and .securityContext.allowPrivilegeEscalation == false
      and (.securityContext.privileged // false) == false
      and .securityContext.capabilities.drop == ["ALL"])' <<<"${deployment}" >/dev/null ||
  fail 'the tahiti service is unpinned or not hardened'
service_nodes="$(kubectl -n "${SERVICE_NS}" get pods -l app.kubernetes.io/name=tahiti -o json |
  jq -r '.items[] | select(.status.phase == "Running") | .spec.nodeName')"
[[ -n "${service_nodes}" ]] || fail 'no tahiti service pod is running'
for node in ${service_nodes}; do
  if jq -e --arg node "${node}" '.items[] | select(.metadata.name == $node)' <<<"${nodes}" >/dev/null; then
    fail 'the tahiti service runs on a sandbox node'
  fi
done
# Callers reach only the protocol port, and only Tahiti sandboxes reach the
# egress proxy's (ADR-059).
kubectl -n "${SERVICE_NS}" get networkpolicy tahiti-ingress -o json | jq -e '
    .spec.podSelector == {matchLabels: {"app.kubernetes.io/name": "tahiti"}}
    and .spec.policyTypes == ["Ingress"]
    and .spec.ingress == [
      {ports: [{protocol: "TCP", port: 8443}]},
      {from: [{
          namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "tahiti-sandboxes"}},
          podSelector: {matchLabels: {"app.kubernetes.io/managed-by": "tahiti"}}}],
        ports: [{protocol: "TCP", port: 8444}]}]' >/dev/null ||
  fail 'the tahiti service is reachable on another port or from other pods'
pass control_plane_service

# Its API entitlements are exactly the driver's and the workspace volumes':
# nothing else is bound, and impersonation proves what it can and cannot do.
granted="$(
  {
    kubectl get rolebindings -A -o json
    kubectl get clusterrolebindings -o json
  } | jq -s -c --arg ns "${SERVICE_NS}" '[.[].items[]
      | select(any(.subjects[]?; .kind == "ServiceAccount" and .name == "tahiti" and .namespace == $ns))
      | "\(.kind)/\(.metadata.namespace // "")/\(.metadata.name)"] | sort'
)"
[[ "${granted}" == '["ClusterRoleBinding//tahiti-runtime-class","ClusterRoleBinding//tahiti-workspace-volumes","RoleBinding/tahiti-sandboxes/tahiti-sandboxes"]' ]] ||
  fail "the tahiti service account has unexpected bindings: ${granted}"
can() {
  kubectl auth can-i --as "${ACCOUNT}" "$@" >/dev/null 2>&1
}
for needed in "create sandboxes.agents.x-k8s.io -n ${NAMESPACE}" "delete sandboxes.agents.x-k8s.io -n ${NAMESPACE}" \
  "get networkpolicies -n ${NAMESPACE}" "get runtimeclasses.node.k8s.io/kata-qemu" \
  "update persistentvolumeclaims -n ${NAMESPACE}" "create jobs.batch -n ${NAMESPACE}" \
  "list pods -n ${NAMESPACE}" "get storageclasses.storage.k8s.io" "get persistentvolumes" \
  "create secrets -n ${NAMESPACE}" "patch secrets -n ${NAMESPACE}" "delete secrets -n ${NAMESPACE}"; do
  # shellcheck disable=SC2086 # each entry is a verb, a resource, and flags
  can ${needed} || fail "the tahiti service account cannot ${needed}"
done
for denied in "get secrets -n ${NAMESPACE}" "get secrets -n ${SERVICE_NS}" "create pods -n ${NAMESPACE}" \
  "create pods/exec -n ${NAMESPACE}" "list sandboxes.agents.x-k8s.io -n ${NAMESPACE}" \
  "create sandboxes.agents.x-k8s.io -n default" "delete networkpolicies -n ${NAMESPACE}" \
  "get runtimeclasses.node.k8s.io/gvisor" "list nodes" "create rolebindings -n ${NAMESPACE}" \
  "delete persistentvolumeclaims -n ${NAMESPACE}" "patch persistentvolumeclaims -n ${NAMESPACE}" \
  "watch pods -n ${NAMESPACE}" "create persistentvolumeclaims -n default" "delete persistentvolumes" \
  "list secrets -n ${NAMESPACE}" "watch secrets -n ${NAMESPACE}" "update secrets -n ${NAMESPACE}" \
  "create secrets -n ${SERVICE_NS}" "create secrets -n default"; do
  # shellcheck disable=SC2086 # each entry is a verb, a resource, and flags
  if can ${denied}; then
    fail "the tahiti service account can ${denied}"
  fi
done
pass control_plane_rbac

jq -cn --arg mode "${MODE}" --argjson checks "${checks}" '{schema_version: 1, mode: $mode, checks: $checks, passed: true}'
