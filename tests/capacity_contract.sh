#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'capacity and performance contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local file="$1"
  local pattern="$2"

  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

command -v jq >/dev/null || fail 'jq is not on PATH'

readonly REPORT=docs/capacity-performance.md
readonly EVIDENCE=runtime/evidence/azure-2026-11-19-capacity.json
readonly CONFIG=runtime/benchmark.json
readonly SCRIPT=scripts/benchmark-capacity.sh

for file in \
  crates/tahiti-bench/Cargo.toml \
  crates/tahiti-bench/tests/benchmark.rs \
  deploy/images/bench-workload/Containerfile \
  deploy/images/bench-browser/Containerfile \
  "${CONFIG}" "${SCRIPT}" "${REPORT}" "${EVIDENCE}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The benchmark plan can choose what to measure, never how a sandbox runs.
for field in runtime_class runtimeClassName resources limits privileged hostPath disable; do
  if grep -Fq "\"${field}" "${ROOT_DIR}/${CONFIG}"; then
    fail "the benchmark config sets ${field}"
  fi
done
jq -e '[.profiles[] | select(.profile == "local-development-gvisor")] | all(.acknowledge_not_production == true)' \
  "${ROOT_DIR}/${CONFIG}" >/dev/null || fail 'gVisor is configured without the ADR-005 acknowledgment'

# The script pins its context and images and refuses a substituted runtime.
assert_contains "${SCRIPT}" 'kubectl config view --raw --minify --context "${CONTEXT}"'
assert_contains "${SCRIPT}" 'every image must be pinned by digest'
assert_contains "${SCRIPT}" 'no fallback is permitted'

# The recorded evidence: both profiles, every distribution with p50/p95/p99,
# controls verified on every sandbox, and a cost.
jq -e '.passed == true' "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'the recorded run did not pass'
jq -e '[.profiles[].profile] == ["production", "local-development"]' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'the evidence must cover the production and local-development profiles'
jq -e '.profiles[0] | .runtime_class == "kata-qemu" and .production == true' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'the production profile was not measured on kata-qemu'
jq -e '.profiles[1] | .runtime_class == "gvisor" and .production == false' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'gVisor must be labeled non-production'
jq -e 'all(.profiles[]; [.cold_start_ms, .warm_start_ms, .exec_ms, .filesystem_ms, .filesystem_mib_per_s, .browser_ms]
  | all(.samples > 0 and .p50 <= .p95 and .p95 <= .p99))' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'a distribution is missing or inconsistent'
jq -e 'all(.profiles[]; .controls_verified >= (.density.ready + 2) and .cost.per_sandbox_hour > 0)' \
  "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'controls or cost are missing from the evidence'
jq -e '.environment.node.nodeInfo.kernelVersion and .pricing.retail_price_per_hour > 0' \
  "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'the environment or price is missing'

# The report maps the results to ADR-005 and states operational thresholds.
assert_contains "${REPORT}" '## Results'
assert_contains "${REPORT}" '## Mapping to ADR-005'
assert_contains "${REPORT}" '## Operational thresholds'
assert_contains "${REPORT}" '## Reproducing'
assert_contains "${REPORT}" "${EVIDENCE}"
assert_contains docs/adr/005-runtime-selection.md 'capacity-performance.md'
assert_contains README.md './tests/capacity_contract.sh'
assert_contains README.md 'cargo test -p tahiti-bench --all-targets'

printf 'capacity and performance contract passed\n'
