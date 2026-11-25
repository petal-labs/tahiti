#!/usr/bin/env bash
# Runs scripts/benchmark-profile-storage.sh against a fake kubectl and proves
# it refuses a substituted runtime, storage class, node set, or image before
# it creates anything (#108). Called by tests/phase6_exit_gate_contract.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SCRIPT="${ROOT_DIR}/scripts/benchmark-profile-storage.sh"
readonly IMAGE='registry.test/tahiti-bench-profile@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

fail() {
  printf 'profile storage refusal fixture failed: %s\n' "$1" >&2
  exit 1
}

fake="$(mktemp -d)"
trap 'rm -rf "${fake}"' EXIT
mkdir "${fake}/bin"
# Answers only the read-only queries the preflight makes. Any other call,
# and any create, apply, exec, or delete, is logged and fails.
cat >"${fake}/bin/kubectl" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${FAKE_LOG}"
case "$*" in
  'config view --raw --minify --context fake') printf 'apiVersion: v1\nkind: Config\ncurrent-context: fake\n' ;;
  'config current-context') printf 'fake\n' ;;
  'get runtimeclass kata-qemu -o jsonpath={.handler}')
    [[ "${FAKE_HANDLER}" != missing ]] || exit 1
    printf '%s' "${FAKE_HANDLER}" ;;
  'get runtimeclass kata-qemu -o json') printf '{}\n' ;;
  'get storageclass profile-class -o json') printf '%s\n' "${FAKE_CLASS}" ;;
  'get nodes '*) printf '%s' "${FAKE_NODES}" ;;
  'get node '*) printf '{"status":{"nodeInfo":{}}}\n' ;;
  *) exit 1 ;;
esac
FAKE
chmod +x "${fake}/bin/kubectl"

readonly GOOD_CLASS='{"metadata":{"name":"profile-class"},"provisioner":"disk.csi.azure.com","parameters":{"skuName":"StandardSSD_LRS","diskEncryptionSetID":"des"},"volumeBindingMode":"WaitForFirstConsumer","reclaimPolicy":"Retain"}'

# refuse <expected message> <handler> <class json> <nodes> [image]
refuse() {
  local expected="$1" output
  : >"${fake}/log"
  if output="$(PATH="${fake}/bin:${PATH}" FAKE_LOG="${fake}/log" FAKE_HANDLER="$2" FAKE_CLASS="$3" \
    FAKE_NODES="$4" "${SCRIPT}" fake tahiti-bench "${5:-${IMAGE}}" profile-class "${fake}/evidence.json" 2>&1)"; then
    fail "the benchmark ran when it should refuse: ${expected}"
  fi
  grep -Fq -- "${expected}" <<<"${output}" || fail "expected '${expected}', got: ${output}"
  if grep -Eq '^(apply|create|delete|exec|label|run|patch|replace) |-n tahiti-bench' "${fake}/log"; then
    fail "the benchmark changed the cluster before refusing: ${expected}"
  fi
  [[ ! -e "${fake}/evidence.json" ]] || fail "a refused run wrote evidence: ${expected}"
}

refuse 'RuntimeClass kata-qemu is backed by runc; no fallback is permitted' runc "${GOOD_CLASS}" 'node-a node-b'
refuse 'RuntimeClass kata-qemu is backed by runsc; no fallback is permitted' runsc "${GOOD_CLASS}" 'node-a node-b'
refuse 'RuntimeClass kata-qemu is missing; no fallback is permitted' missing "${GOOD_CLASS}" 'node-a node-b'
refuse 'StorageClass profile-class is not encrypted with a customer-managed key' kata-qemu \
  "$(jq -c 'del(.parameters.diskEncryptionSetID)' <<<"${GOOD_CLASS}")" 'node-a node-b'
refuse 'StorageClass profile-class is not provisioned by disk.csi.azure.com' kata-qemu \
  "$(jq -c '.provisioner = "file.csi.azure.com"' <<<"${GOOD_CLASS}")" 'node-a node-b'
refuse 'two attested Kata nodes are required' kata-qemu "${GOOD_CLASS}" 'node-a'
refuse 'the image must be pinned by digest' kata-qemu "${GOOD_CLASS}" 'node-a node-b' \
  registry.test/tahiti-bench-profile:latest

printf 'profile storage refusal fixture passed\n'
