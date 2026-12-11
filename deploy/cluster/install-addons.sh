#!/usr/bin/env bash
# Installs the pinned cluster add-ons Tahiti requires. See docs/deployment.md.
# Every manifest and chart is checked against a pinned SHA-256, and every
# image is rewritten to a pinned digest before it is applied.
#
#   install-addons.sh <exact-kube-context> [--gvisor-development]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ROOT_DIR

readonly FLANNEL_URL='https://github.com/flannel-io/flannel/releases/download/v0.27.4/kube-flannel.yml'
readonly FLANNEL_SHA256='f17c57f82ffef1d53dbf558ac30755241980563044622778a15df339e4346c57'
readonly FLANNEL_IMAGE='ghcr.io/flannel-io/flannel@sha256:2ff3c5cb44d0e27b09f27816372084c98fa12486518ca95cb4a970f4a1a464c4'
readonly FLANNEL_CNI_IMAGE='ghcr.io/flannel-io/flannel-cni-plugin@sha256:25bd091c1867d0237432a4bcb5da720f39198b7d80edcae3bdf08262d242985c'
readonly METRICS_URL='https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.1/components.yaml'
readonly METRICS_SHA256='3c7f57cdbee0f57fb0259a150e8f6d6cb4f29d72d1aa5dce8803151dd6d4c2a1'
readonly METRICS_IMAGE='registry.k8s.io/metrics-server/metrics-server@sha256:9b0ba1926e1d3089673f45461c3c1416109dea33b3ba3434048defd380df329b'
readonly HELM_URL='https://get.helm.sh/helm-v3.19.0-linux-amd64.tar.gz'
readonly HELM_SHA256='a7f81ce08007091b86d8bd696eb4d86b8d0f2e1b9f6c714be62f82f96a594496'
readonly KATA_CHART='oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy'
readonly KATA_CHART_VERSION='4.3.1'
readonly KATA_CHART_SHA256='c25077416d37c178bf72df0204ea3ba89418efad1b1299b0d5d34ec02556187e'
readonly KATA_IMAGE='quay.io/kata-containers/kata-deploy@sha256:7399058e3e6378a766770345abcf9b20b53611a419b1b56e71162c6ac1bf625a'
readonly KATA_KUBECTL_IMAGE='quay.io/kata-containers/kubectl@sha256:a6b7c5f18b52096f0b60885e292484dfb72ec99a56184c02559c7bd9fcbea32f'
readonly KATA_DISPATCHER_IMAGE='ghcr.io/kata-containers/k8s-job-dispatcher@sha256:b2540bc9c85d52c4ad96b82d4b2579d2169069f2f77725df50e0278373c1927e'

fail() {
  printf 'add-on installation failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -ge 1 && $# -le 2 ]] || fail "usage: $0 <exact-kube-context> [--gvisor-development]"
readonly CONTEXT="$1"
gvisor=false
case "${2:-}" in
  '') ;;
  --gvisor-development) gvisor=true ;;
  *) fail "usage: $0 <exact-kube-context> [--gvisor-development]" ;;
esac
for tool in kubectl curl sha256sum tar; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"

fetch() {
  local url="$1" sha256="$2" output="$3"
  curl -fsSL "${url}" -o "${output}"
  printf '%s  %s\n' "${sha256}" "${output}" | sha256sum -c --quiet ||
    fail "$(basename "${url}") does not match its pinned checksum"
}

# Pod network. The node baseline later restricts sandbox pods, not this.
fetch "${FLANNEL_URL}" "${FLANNEL_SHA256}" "${work}/flannel.yml"
sed -e "s#ghcr.io/flannel-io/flannel-cni-plugin:v1.8.0-flannel1#${FLANNEL_CNI_IMAGE}#" \
  -e "s#ghcr.io/flannel-io/flannel:v0.27.4#${FLANNEL_IMAGE}#" "${work}/flannel.yml" >"${work}/flannel.pinned.yml"
kubectl apply -f "${work}/flannel.pinned.yml" >/dev/null
kubectl -n kube-flannel rollout status daemonset/kube-flannel-ds --timeout=300s >/dev/null

# Metrics Server verifies kubelet serving certificates (deploy/cluster/kubeadm.yaml).
fetch "${METRICS_URL}" "${METRICS_SHA256}" "${work}/metrics.yaml"
sed "s#registry.k8s.io/metrics-server/metrics-server:v0.9.1#${METRICS_IMAGE}#" "${work}/metrics.yaml" \
  >"${work}/metrics.pinned.yaml"
kubectl apply -f "${work}/metrics.pinned.yaml" >/dev/null

# Helm, then Kata on the nodes labelled as Kata hosts only.
fetch "${HELM_URL}" "${HELM_SHA256}" "${work}/helm.tar.gz"
tar -C "${work}" -xzf "${work}/helm.tar.gz" linux-amd64/helm
helm="${work}/linux-amd64/helm"
(cd "${work}" && "${helm}" pull "${KATA_CHART}" --version "${KATA_CHART_VERSION}" >/dev/null)
printf '%s  %s\n' "${KATA_CHART_SHA256}" "${work}/kata-deploy-${KATA_CHART_VERSION}.tgz" | sha256sum -c --quiet ||
  fail 'the kata-deploy chart does not match its pinned checksum'
# Sandbox nodes are tainted before any add-on is installed, so the Kata
# installer tolerates that taint. Its dispatcher, the only component holding
# credentials, stays on the control plane.
"${helm}" upgrade --install kata-deploy "${work}/kata-deploy-${KATA_CHART_VERSION}.tgz" \
  --namespace kata-system --create-namespace \
  --set-string nodeSelector."katacontainers\.io/kata-runtime-host"=true \
  --set 'tolerations[0].key=tahiti.dev/sandbox' --set 'tolerations[0].operator=Equal' \
  --set-string 'tolerations[0].value=true' --set 'tolerations[0].effect=NoSchedule' \
  --set-string job.dispatcherNodeSelector."node-role\.kubernetes\.io/control-plane"= \
  --set 'job.dispatcherTolerations[0].key=node-role.kubernetes.io/control-plane' \
  --set 'job.dispatcherTolerations[0].operator=Exists' \
  --set 'job.dispatcherTolerations[0].effect=NoSchedule' \
  --set-string image.reference="${KATA_IMAGE}" \
  --set-string kubectlImage.reference="${KATA_KUBECTL_IMAGE}" \
  --set-string job.dispatcherImage.reference="${KATA_DISPATCHER_IMAGE}" \
  --wait --timeout 15m >/dev/null
[[ "$(kubectl get runtimeclass kata-qemu -o jsonpath='{.handler}')" == kata-qemu ]] ||
  fail 'RuntimeClass kata-qemu is missing or backed by another handler'

if [[ "${gvisor}" == true ]]; then
  # Development clusters only (ADR-005); production never installs this class.
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
EOF
fi

kubectl -n kube-system rollout status deployment/metrics-server --timeout=300s >/dev/null
"${ROOT_DIR}/scripts/install-agent-sandbox.sh" "${CONTEXT}" >/dev/null
printf 'installed the Tahiti add-ons for context %s\n' "${CONTEXT}"
