#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'Kubernetes driver contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  local file="$1"
  local pattern="$2"
  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

assert_file crates/tahiti-driver-k8s/Cargo.toml
assert_file crates/tahiti-driver-k8s/src/driver.rs
assert_file crates/tahiti-driver-k8s/src/manifest.rs
assert_file crates/tahiti-driver-k8s/src/tests.rs

# Production is the default profile and is pinned to Kata's own handler.
assert_contains crates/tahiti-driver-k8s/src/config.rs 'Self::with_profile(namespace.into(), RuntimeProfile::Production)'
[[ "$(grep -c 'Self::Production => "kata-qemu",' "${ROOT_DIR}/crates/tahiti-driver-k8s/src/config.rs")" == 2 ]] ||
  fail 'the production profile is not pinned to the kata-qemu class and handler'
# Every create proves the runtime before anything exists, and so does the
# service's startup preflight: two create paths and one preflight.
[[ "$(grep -c 'self.verify_runtime(' "${ROOT_DIR}/crates/tahiti-driver-k8s/src/driver.rs")" == 3 ]] ||
  fail 'a create path skips the RuntimeClass preflight'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.verify_runtime(PREFLIGHT_RESOURCE)'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"apiVersion": "agents.x-k8s.io/v1beta1"'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"automountServiceAccountToken": false'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"hostNetwork": false'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"privileged": false'
# The driver's tests run in the workspace-wide Unit tests job.
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs 'tahiti.dev/lease'
# Runtime-enforced budgets are authoritative for guest commands (ADR-014).
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"limits": {"cpu": "1", "memory": "1Gi"}'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"emptyDir": {"sizeLimit": "1Gi"}'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'impl ReconcileDriver for KubernetesSandboxDriver'
# No sandbox exists without the namespace deny-all isolation policy.
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"policyTypes": ["Ingress", "Egress"]'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.ensure_isolation().await?;'

# ADR-005 permits exactly one non-Kata runtime: gVisor, behind the typed
# local-development profile in config.rs. No other source names a runtime,
# and runc is never named at all.
config="${ROOT_DIR}/crates/tahiti-driver-k8s/src/config.rs"
[[ "$(grep -c '"gvisor"' "${config}")" == 1 && "$(grep -c '"runsc"' "${config}")" == 1 ]] ||
  fail 'gVisor is named outside its single ADR-005 profile'
grep -E '"(gvisor|runsc)"' "${config}" | grep -vq 'Self::LocalDevelopmentGvisor =>' &&
  fail 'gVisor is reachable outside the local development profile'
if grep -REl '"(gvisor|runsc|runc)"' "${ROOT_DIR}/crates/tahiti-driver-k8s/src" |
  grep -Ev '/(config|tests)\.rs$' | grep -q .; then
  fail 'production driver contains a weaker runtime fallback'
fi
if grep -Fq '"runc"' "${config}"; then
  fail 'runc is configurable'
fi

# The Kata production profile is qualified live and documented (ADR-005).
assert_file crates/tahiti-driver-k8s/tests/kata_qualification.rs
assert_file scripts/qualify-kata-profile.sh
assert_file docs/kata-production-profile.md
assert_contains scripts/qualify-kata-profile.sh 'kubectl config view --raw --minify --context "${CONTEXT}"'
assert_contains scripts/qualify-kata-profile.sh '[[ "${handler}" == kata-qemu ]]'
assert_contains crates/tahiti-driver-k8s/tests/kata_qualification.rs 'observed.guest_kernel, observed.node_kernel,'
assert_contains docs/adr/005-runtime-selection.md 'docs/kata-production-profile.md'
assert_contains README.md 'docs/kata-production-profile.md'
# The production profile has a passing live qualification record.
assert_file runtime/evidence/azure-2026-11-19-kata-production.json
assert_contains runtime/evidence/azure-2026-11-19-kata-production.json '"passed": true'
assert_contains runtime/evidence/azure-2026-11-19-kata-production.json '"handler": "kata-qemu"'

printf 'Kubernetes driver contract passed\n'
