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

assert_contains crates/tahiti-driver-k8s/src/config.rs 'pub(crate) const RUNTIME_CLASS: &str = "kata-qemu";'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"apiVersion": "agents.x-k8s.io/v1beta1"'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"automountServiceAccountToken": false'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"hostNetwork": false'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"privileged": false'
assert_contains .github/workflows/ci.yml 'name: Kubernetes sandbox driver'
assert_contains .github/workflows/ci.yml 'cargo test -p tahiti-driver-k8s --all-targets'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs 'tahiti.dev/lease'
# Runtime-enforced budgets are authoritative for guest commands (ADR-014).
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"limits": {"cpu": "1", "memory": "1Gi"}'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"emptyDir": {"sizeLimit": "1Gi"}'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'impl ReconcileDriver for KubernetesSandboxDriver'
# No sandbox exists without the namespace deny-all isolation policy.
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"policyTypes": ["Ingress", "Egress"]'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.ensure_isolation().await?;'

if grep -REq 'RuntimeClass.*(gvisor|runc)|runtime_class.*(gvisor|runc)' \
  "${ROOT_DIR}/crates/tahiti-driver-k8s/src"; then
  fail 'production driver contains a weaker runtime fallback'
fi

printf 'Kubernetes driver contract passed\n'
