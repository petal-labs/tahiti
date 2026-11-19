#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
fail() { printf 'runtime feasibility contract failed: %s\n' "$1" >&2; exit 1; }
assert_file() { [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"; }
assert_contains() { grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"; }

assert_file crates/tahiti-driver-k8s-spike/Cargo.toml
assert_file runtime/components.json
assert_file runtime/conformance.json
assert_file runtime/evidence/azure-2026-11-16.json
assert_file scripts/install-agent-sandbox.sh
assert_file docs/adr/005-runtime-selection.md
assert_file docs/runtime-feasibility.md
assert_contains runtime/components.json '"version": "v1.0.11"'
assert_contains runtime/components.json '"controller_image": "registry.k8s.io/agent-sandbox/agent-sandbox-controller@sha256:'
assert_contains runtime/components.json '"sandboxd_image": "registry.k8s.io/agent-sandbox/sandboxd@sha256:'
assert_contains runtime/conformance.json '"runtime_classes": ["kata-qemu", "gvisor"]'
assert_contains docs/adr/005-runtime-selection.md 'No automatic fallback'
assert_contains runtime/evidence/azure-2026-11-16.json '"passed": true'
assert_contains .github/workflows/ci.yml 'cargo test --workspace --all-targets --all-features'
printf 'runtime feasibility contract passed\n'
