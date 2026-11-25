#!/usr/bin/env bash
# Measures the browser profile on an encrypted per-workspace volume against an
# ephemeral tmpfs profile, on Kata and the production storage class (#108,
# ADR-032 DG-03), and writes one evidence record. See docs/phase6-exit-gate.md.
#
#   ./scripts/benchmark-profile-storage.sh <exact-kube-context> <namespace> \
#     <bench-profile image@sha256:...> <storage class> <evidence.json>
#
# The image is deploy/images/bench-profile, built at this commit. Set
# TAHITI_BENCH_RUNS (3 to 200, default 10) for more samples. Nothing is
# created until the runtime, the storage class, and the nodes are proven; a
# substitute is refused, never measured.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly KATA=kata-qemu
readonly PROVISIONER=disk.csi.azure.com
readonly BENCH=/usr/local/bin/tahiti-profile-bench
readonly CHROMIUM=/usr/lib/chromium/chromium

fail() {
  printf 'profile storage benchmark failed: %s\n' "$1" >&2
  exit 1
}

[[ $# -eq 5 ]] ||
  fail "usage: $0 <exact-kube-context> <namespace> <bench-profile image@sha256:...> <storage class> <evidence.json>"
readonly CONTEXT="$1" NAMESPACE="$2" IMAGE="$3" CLASS="$4" EVIDENCE="$5"
[[ "${IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]] || fail 'the image must be pinned by digest'
[[ "${NAMESPACE}" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] || fail 'the namespace must be a DNS label'
[[ "${CLASS}" =~ ^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$ ]] || fail 'the storage class must be a DNS name'
RUNS="${TAHITI_BENCH_RUNS:-10}"
if ! [[ "${RUNS}" =~ ^[0-9]+$ ]] || ((RUNS < 3 || RUNS > 200)); then
  fail 'TAHITI_BENCH_RUNS must be 3 to 200'
fi
readonly RUNS
for tool in kubectl jq git openssl perl; do
  command -v "${tool}" >/dev/null || fail "${tool} is not on PATH"
done

work="$(mktemp -d)"
created=false
cleanup() {
  if [[ "${created}" == true ]]; then
    kubectl delete namespace "${NAMESPACE}" --wait=true --timeout=10m >/dev/null 2>&1 || true
    # The production class retains its disks; nothing outlives the run.
    kubectl get pv -l "tahiti.dev/bench-namespace=${NAMESPACE}" -o name 2>/dev/null |
      xargs -r kubectl delete --wait=true >/dev/null 2>&1 || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

# Work against a private kubeconfig pinned to the requested context, so the
# caller's current context can never be used by mistake or changed.
kubectl config view --raw --minify --context "${CONTEXT}" >"${work}/kubeconfig" ||
  fail "unknown kube context ${CONTEXT}"
export KUBECONFIG="${work}/kubeconfig"
[[ "$(kubectl config current-context)" == "${CONTEXT}" ]] || fail 'context pinning failed'

# 1. The production RuntimeClass exists and is really Kata.
handler="$(kubectl get runtimeclass "${KATA}" -o jsonpath='{.handler}')" ||
  fail "RuntimeClass ${KATA} is missing; no fallback is permitted"
[[ "${handler}" == "${KATA}" ]] || fail "RuntimeClass ${KATA} is backed by ${handler}; no fallback is permitted"
overhead="$(kubectl get runtimeclass "${KATA}" -o json | jq -c '.overhead.podFixed // {}')"

# 2. The storage class is Azure Disk, encrypted with a customer-managed key.
class_json="$(kubectl get storageclass "${CLASS}" -o json)" || fail "StorageClass ${CLASS} is missing"
[[ "$(jq -r '.provisioner' <<<"${class_json}")" == "${PROVISIONER}" ]] ||
  fail "StorageClass ${CLASS} is not provisioned by ${PROVISIONER}"
[[ -n "$(jq -r '.parameters.diskEncryptionSetID // empty' <<<"${class_json}")" ]] ||
  fail "StorageClass ${CLASS} is not encrypted with a customer-managed key"
storage_class="$(jq -c '{name: .metadata.name, provisioner, customer_managed_key: true,
  sku: (.parameters.skuName // .parameters.skuname // "default"), binding: .volumeBindingMode,
  reclaim: .reclaimPolicy}' <<<"${class_json}")"

# 3. Two baseline-attested Kata nodes, so every restart lands on new compute.
read -r -a nodes <<<"$(kubectl get nodes -l "tahiti.dev/network-baseline=v1,katacontainers.io/kata-runtime-host=true" \
  -o jsonpath='{.items[*].metadata.name}')"
[[ "${#nodes[@]}" -ge 2 ]] || fail 'two attested Kata nodes are required'
node_info="$(kubectl get node "${nodes[0]}" -o json |
  jq -c '.status.nodeInfo | {kernelVersion, containerRuntimeVersion, kubeletVersion, osImage, architecture}')"

# 4. The result names the commit that ran.
cd "${ROOT_DIR}"
commit="$(git rev-parse HEAD)"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail 'the working tree must be clean'

now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
distribution() {
  jq -s -c 'sort | {samples: length, p50: .[length / 2 | floor], p95: .[((length * 95 + 99) / 100 | floor) - 1]}'
}
# One phase6-overhead line per metric becomes one object per metric. The
# first line shares its line with the test harness's own output.
metrics() {
  grep -o 'phase6-overhead .*' "$1" |
    jq -R 'split(" ")[1:] | map(split("=") | {(.[0]): (.[1] | (tonumber? // .))}) | add' |
    jq -s -c 'map({(.metric): del(.metric)}) | add'
}

pod_manifest() {
  local name="$1" node="$2" storage="$3" profile
  if [[ "${storage}" == tmpfs ]]; then
    profile='{"name": "profile", "emptyDir": {"medium": "Memory", "sizeLimit": "1Gi"}}'
  else
    profile='{"name": "profile", "persistentVolumeClaim": {"claimName": "profile"}}'
  fi
  jq -n --arg name "${name}" --arg node "${node}" --arg image "${IMAGE}" --argjson profile "${profile}" '{
    apiVersion: "v1", kind: "Pod",
    metadata: {name: $name, labels: {"app.kubernetes.io/name": "tahiti-bench-profile"}},
    spec: {
      runtimeClassName: "kata-qemu",
      nodeSelector: {"kubernetes.io/hostname": $node},
      tolerations: [{key: "tahiti.dev/sandbox", operator: "Equal", value: "true", effect: "NoSchedule"}],
      automountServiceAccountToken: false, enableServiceLinks: false,
      restartPolicy: "Never", terminationGracePeriodSeconds: 5,
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532,
        fsGroupChangePolicy: "OnRootMismatch", seccompProfile: {type: "RuntimeDefault"}},
      containers: [{
        name: "bench", image: $image,
        resources: {requests: {cpu: "1", memory: "2Gi"}, limits: {cpu: "2", memory: "4Gi"}},
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true,
          capabilities: {drop: ["ALL"]}},
        readinessProbe: {exec: {command: ["/usr/bin/test", "-w", "/profile"]}, periodSeconds: 1},
        volumeMounts: [{name: "profile", mountPath: "/profile"}, {name: "tmp", mountPath: "/tmp"},
          {name: "shm", mountPath: "/dev/shm"}]
      }],
      volumes: [$profile, {name: "tmp", emptyDir: {}},
        {name: "shm", emptyDir: {medium: "Memory", sizeLimit: "512Mi"}}]
    }}'
}

# Starts a pod and prints the milliseconds from create until its profile
# mount is writable.
start_pod() {
  local name="$1" node="$2" storage="$3" started
  started="$(now_ms)"
  pod_manifest "${name}" "${node}" "${storage}" | kubectl -n "${NAMESPACE}" apply -f - >/dev/null
  kubectl -n "${NAMESPACE}" wait --for=condition=Ready "pod/${name}" --timeout=15m >/dev/null ||
    fail "pod ${name} never became ready"
  printf '%d\n' "$(($(now_ms) - started))"
}

stop_pod() {
  kubectl -n "${NAMESPACE}" delete pod "$1" --wait=true --timeout=10m >/dev/null
}

# What the API says about a running pod: its runtime, its node's kernel, and
# where its profile is mounted from.
attest() {
  local name="$1" storage="$2" pod node kernel
  pod="$(kubectl -n "${NAMESPACE}" get pod "${name}" -o json)"
  [[ "$(jq -r '.spec.runtimeClassName' <<<"${pod}")" == "${KATA}" ]] || fail "pod ${name} is not on ${KATA}"
  node="$(jq -r '.spec.nodeName' <<<"${pod}")"
  kernel="$(kubectl get node "${node}" -o jsonpath='{.status.nodeInfo.kernelVersion}')"
  if [[ "${storage}" == tmpfs ]]; then
    jq -e '.spec.volumes[] | select(.name == "profile") | .emptyDir.medium == "Memory"' <<<"${pod}" >/dev/null ||
      fail "pod ${name}'s profile is not memory-backed"
    jq -n -c --arg kernel "${kernel}" \
      '{runtime_class: "kata-qemu", handler: "kata-qemu", node_kernel: $kernel, storage: "tmpfs"}'
    return
  fi
  local claim volume
  claim="$(kubectl -n "${NAMESPACE}" get pvc profile -o json)"
  jq -e --arg class "${CLASS}" '.status.phase == "Bound" and .spec.storageClassName == $class' <<<"${claim}" >/dev/null ||
    fail "the profile claim is not bound on ${CLASS}"
  volume="$(kubectl get pv "$(jq -r '.spec.volumeName' <<<"${claim}")" -o json)"
  jq -e --arg class "${CLASS}" --arg driver "${PROVISIONER}" \
    '.spec.storageClassName == $class and .spec.csi.driver == $driver' <<<"${volume}" >/dev/null ||
    fail "the profile volume is not an ${PROVISIONER} disk of ${CLASS}"
  kubectl label pv "$(jq -r '.metadata.name' <<<"${volume}")" "tahiti.dev/bench-namespace=${NAMESPACE}" \
    --overwrite >/dev/null
  jq -n -c --arg kernel "${kernel}" --argjson class "${storage_class}" \
    '{runtime_class: "kata-qemu", handler: "kata-qemu", node_kernel: $kernel, storage: "encrypted-volume",
      storage_class: ($class | {name, provisioner, customer_managed_key})}'
}

# Runs one ignored test in a pod; its output lands in "${work}/<log>".
run_test() {
  local name="$1" storage="$2" test="$3" log="$4" attestation
  shift 4
  attestation="$(attest "${name}" "${storage}")"
  kubectl -n "${NAMESPACE}" exec "${name}" -- env TAHITI_PROFILE_ROOT=/profile \
    "TAHITI_PROFILE_ATTESTATION=${attestation}" "TAHITI_BENCH_RUNS=${RUNS}" "$@" \
    "${BENCH}" --ignored --exact --nocapture --test-threads=1 "${test}" >"${work}/${log}" 2>&1 || {
    tail -n 40 "${work}/${log}" >&2
    fail "${test} failed in ${name}"
  }
  grep -q '^test result: ok. 1 passed' "${work}/${log}" || fail "${test} did not run exactly once"
}

kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
created=true

# The tmpfs comparison: the benchmark, then pod starts alternating nodes.
start_pod tmpfs-bench "${nodes[0]}" tmpfs >/dev/null
[[ "$(kubectl -n "${NAMESPACE}" exec tmpfs-bench -- cat /etc/tahiti-commit)" == "${commit}" ]] ||
  fail 'the image was not built from this commit'
chromium="$(kubectl -n "${NAMESPACE}" exec tmpfs-bench -- "${CHROMIUM}" --version)"
guest_kernel="$(kubectl -n "${NAMESPACE}" exec tmpfs-bench -- cat /proc/sys/kernel/osrelease)"
run_test tmpfs-bench tmpfs profile_storage_overhead_is_measured_on_kata tmpfs.log
stop_pod tmpfs-bench
# Every node pulls the image before anything is timed.
start_pod warm-up "${nodes[1]}" tmpfs >/dev/null
stop_pod warm-up
: >"${work}/tmpfs-start"
for ((run = 0; run < RUNS; run++)); do
  start_pod "tmpfs-${run}" "${nodes[run % 2]}" tmpfs >>"${work}/tmpfs-start"
  stop_pod "tmpfs-${run}"
done

# The encrypted volume: a new claim on the production class. The first pod
# waits for the disk to be provisioned and attached.
jq -n --arg class "${CLASS}" '{apiVersion: "v1", kind: "PersistentVolumeClaim", metadata: {name: "profile"},
  spec: {accessModes: ["ReadWriteOncePod"], storageClassName: $class, resources: {requests: {storage: "4Gi"}}}}' |
  kubectl -n "${NAMESPACE}" apply -f - >/dev/null
first_attach="$(start_pod volume-bench "${nodes[0]}" encrypted-volume)"
run_test volume-bench encrypted-volume profile_storage_overhead_is_measured_on_kata volume.log
stop_pod volume-bench

# Login retention across restarts: sign in once, then restart on the other
# node every time, each restart a new VM attaching the same disk.
site_key="$(openssl rand -hex 32)"
start_pod retention-0 "${nodes[1]}" encrypted-volume >/dev/null
run_test retention-0 encrypted-volume login_is_retained_across_restarts_on_the_encrypted_volume \
  retention-0.log TAHITI_RETENTION_PHASE=sign-in "TAHITI_SITE_KEY=${site_key}"
stop_pod retention-0
: >"${work}/volume-attach"
retained=0
for ((run = 1; run <= RUNS; run++)); do
  start_pod "retention-${run}" "${nodes[(run + 1) % 2]}" encrypted-volume >>"${work}/volume-attach"
  run_test "retention-${run}" encrypted-volume login_is_retained_across_restarts_on_the_encrypted_volume \
    "retention-${run}.log" TAHITI_RETENTION_PHASE=check "TAHITI_SITE_KEY=${site_key}"
  grep -q '^phase6-overhead metric=restart_login_retention retained=1$' "${work}/retention-${run}.log" &&
    retained=$((retained + 1))
  stop_pod "retention-${run}"
done
unset site_key
((retained == RUNS)) || fail "the login survived ${retained} of ${RUNS} restarts"

tmpfs_start="$(distribution <"${work}/tmpfs-start")"
volume_attach="$(distribution <"${work}/volume-attach")"
jq -n \
  --arg captured_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "${commit}" \
  --arg chromium "${chromium}" \
  --arg guest_kernel "${guest_kernel}" \
  --arg handler "${handler}" \
  --argjson overhead "${overhead}" \
  --argjson node "${node_info}" \
  --argjson storage_class "${storage_class}" \
  --argjson runs "${RUNS}" \
  --argjson tmpfs "$(metrics "${work}/tmpfs.log")" \
  --argjson volume "$(metrics "${work}/volume.log")" \
  --argjson first_attach "${first_attach}" \
  --argjson tmpfs_start "${tmpfs_start}" \
  --argjson volume_attach "${volume_attach}" \
  --argjson retained "${retained}" \
  '{schema_version: 1, issue: 108, captured_at: $captured_at, commit: $commit, passed: true,
    runtime_class: {name: "kata-qemu", handler: $handler, overhead: $overhead},
    node: $node, guest_kernel: $guest_kernel, chromium: $chromium,
    storage_class: $storage_class, runs: $runs,
    results: {"encrypted-volume": $volume, tmpfs: $tmpfs},
    pod_start_ms: {
      volume_first_attach: $first_attach,
      volume_attach: $volume_attach,
      tmpfs: $tmpfs_start,
      attach_overhead_p50: ($volume_attach.p50 - $tmpfs_start.p50)
    },
    restart_login_retention: {retained: $retained, restarts: $runs, alternating_nodes: true}}' >"${EVIDENCE}"
printf 'profile storage benchmark passed; evidence written to %s\n' "${EVIDENCE}"
