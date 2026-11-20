#!/usr/bin/env bash
# Measures capacity and performance on a dedicated, credential-free test
# cluster and writes one evidence file. See docs/capacity-performance.md.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly PRICES_API='https://prices.azure.com/api/retail/prices'

fail() {
  printf 'capacity benchmark failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 7 ]] || fail "usage: $0 <exact-kube-context> <namespace> <workload image> <browser image> <azure region> <azure vm size> <evidence.json>"
readonly CONTEXT="$1" NAMESPACE="$2" WORKLOAD_IMAGE="$3" BROWSER_IMAGE="$4" REGION="$5" VM_SIZE="$6" EVIDENCE="$7"
for image in "${WORKLOAD_IMAGE}" "${BROWSER_IMAGE}"; do
  [[ "${image}" =~ @sha256:[0-9a-f]{64}$ ]] || fail 'every image must be pinned by digest'
done
[[ "${REGION}" =~ ^[a-z0-9]+$ ]] || fail 'the region must be an Azure region name'
[[ "${VM_SIZE}" =~ ^Standard_[A-Za-z0-9_]+$ ]] || fail 'the VM size must be an Azure size name'
for tool in kubectl jq curl cargo; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"
[[ "$(kubectl config current-context)" == "${CONTEXT}" ]] || fail 'context pinning failed'

# Every profile's runtime must be genuine before anything is created; the
# driver checks again on every create.
runtime_classes='[]'
for class in kata-qemu:kata-qemu gvisor:runsc; do
  name="${class%%:*}" expected="${class##*:}"
  handler="$(kubectl get runtimeclass "${name}" -o jsonpath='{.handler}')" ||
    fail "RuntimeClass ${name} is missing; no fallback is permitted"
  [[ "${handler}" == "${expected}" ]] || fail "RuntimeClass ${name} is backed by ${handler}"
  overhead="$(kubectl get runtimeclass "${name}" -o json | jq -c '.overhead.podFixed // {}')"
  runtime_classes="$(jq -c --arg name "${name}" --arg handler "${handler}" --argjson overhead "${overhead}" \
    '. + [{name: $name, handler: $handler, overhead: $overhead}]' <<<"${runtime_classes}")"
done
nodes="$(kubectl get nodes -l tahiti.dev/network-baseline=v1 -o json)"
[[ "$(jq '.items | length' <<<"${nodes}")" -eq 1 ]] ||
  fail 'exactly one node must be attested for the network baseline'
node="$(jq -c '.items[0] | {nodeInfo: (.status.nodeInfo | {kernelVersion, containerRuntimeVersion, kubeletVersion, osImage, architecture}), capacity: .status.capacity, allocatable: .status.allocatable}' <<<"${nodes}")"
kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes >/dev/null || fail 'the metrics API is unavailable'

# The list price, pay-as-you-go Linux, for the node's size and region.
filter="serviceName eq 'Virtual Machines' and armRegionName eq '${REGION}' and armSkuName eq '${VM_SIZE}' and priceType eq 'Consumption'"
curl --fail --silent --show-error --get --data-urlencode "\$filter=${filter}" "${PRICES_API}" >"${work}/prices.json" ||
  fail 'the Azure Retail Prices API is unavailable'
price="$(jq -c '[.Items[] | select((.productName | test("Windows") | not) and (.skuName | test("Spot|Low Priority") | not) and .unitOfMeasure == "1 Hour")]' "${work}/prices.json")"
[[ "$(jq length <<<"${price}")" -eq 1 ]] || fail 'expected exactly one Linux pay-as-you-go price'
price="$(jq -c '.[0] | {currency: .currencyCode, retail_price_per_hour: .retailPrice, effective_start: .effectiveStartDate, meter: .meterName}' <<<"${price}")"

kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
jq --arg namespace "${NAMESPACE}" --arg workload "${WORKLOAD_IMAGE}" --arg browser "${BROWSER_IMAGE}" \
  '.namespace = $namespace | .workload_image = $workload | .browser_image = $browser' \
  "${ROOT_DIR}/runtime/benchmark.json" >"${work}/benchmark.json"

cd "${ROOT_DIR}"
cargo run --quiet --release -p tahiti-bench --bin tahiti-bench -- "${work}/benchmark.json" >"${work}/report.json" ||
  fail "the benchmark did not pass: $(jq -c '.error' "${work}/report.json" 2>/dev/null)"
jq -e '.passed == true' "${work}/report.json" >/dev/null || fail 'the benchmark did not pass'

# Cost per sandbox-hour is the node's list price over its measured density.
jq -n \
  --arg captured_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$(git rev-parse HEAD)" \
  --arg region "${REGION}" \
  --arg vm_size "${VM_SIZE}" \
  --argjson node "${node}" \
  --argjson runtime_classes "${runtime_classes}" \
  --argjson price "${price}" \
  --slurpfile components runtime/components.json \
  --slurpfile config "${work}/benchmark.json" \
  --slurpfile report "${work}/report.json" \
  '{schema_version: 1, captured_at: $captured_at, commit: $commit,
    environment: {provider: "azure", region: $region, vm_size: $vm_size, node: $node,
                  runtime_classes: $runtime_classes, components: $components[0]},
    config: $config[0],
    pricing: ($price + {source: "Azure Retail Prices API", basis: "pay-as-you-go Linux list price, excluding discounts, storage, and egress"}),
    profiles: [$report[0].profiles[] | . + {cost: {
      per_sandbox_hour: (if .density.ready > 0 then $price.retail_price_per_hour / .density.ready else null end),
      node_time_per_1000_cold_starts: ($price.retail_price_per_hour * .cold_start_ms.p50 / 3600000 * 1000)
    }}],
    passed: true}' >"${EVIDENCE}"
printf 'capacity benchmark passed; evidence written to %s\n' "${EVIDENCE}"
