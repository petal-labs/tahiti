#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'release documentation contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local file="$1"
  local pattern="$2"

  grep -Fq -- "${pattern}" "${ROOT_DIR}/${file}" ||
    fail "${file} does not contain ${pattern}"
}

command -v jq >/dev/null || fail 'jq is not on PATH'

readonly INSTALL=docs/install.md
readonly COMPATIBILITY=docs/compatibility.md
readonly CONFIGURATION=docs/configuration.md
readonly CONTRACTS=docs/api-contracts.md
readonly OPERATIONS=docs/operations.md
readonly CHECKLIST=docs/release-checklist.md
readonly BLOCKERS=docs/release-blockers.md
readonly THREATS=docs/security/threat-model.md
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-fresh-install.json
readonly OPERATOR_FILES=(
  "${INSTALL}" "${COMPATIBILITY}" "${CONFIGURATION}" "${CONTRACTS}" "${OPERATIONS}"
  "${CHECKLIST}" "${BLOCKERS}" "${THREATS}"
)
readonly DEPLOY_SCRIPTS=(
  deploy/cluster/prepare-node.sh
  deploy/cluster/install-addons.sh
  deploy/service/install-service.sh
  deploy/service/namespace.yaml
  deploy/service/tahiti.yaml
  deploy/service/state-volume.yaml
  scripts/verify-default-install.sh
  scripts/release-images.sh
)

for file in "${OPERATOR_FILES[@]}" "${DEPLOY_SCRIPTS[@]}" deploy/cluster/kubeadm.yaml "${EVIDENCE}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Each document covers its required topics.
while IFS='|' read -r file heading; do
  assert_contains "${file}" "${heading}"
done <<'SECTIONS'
docs/install.md|## Supported topology
docs/install.md|## Prepare every node
docs/install.md|## Install the runtimes and add-ons
docs/install.md|## Attest and isolate sandbox nodes
docs/install.md|## Verify the installation
docs/install.md|## Secure defaults
docs/compatibility.md|## Supported versions
docs/compatibility.md|## Unsupported
docs/configuration.md|## Defaults
docs/configuration.md|## Runtime profiles
docs/configuration.md|## Egress
docs/configuration.md|## Connector broker
docs/configuration.md|## Memory broker
docs/configuration.md|## Workspace volumes
docs/configuration.md|## Supply chain
docs/api-contracts.md|## Sandbox protocol
docs/api-contracts.md|## Compatibility rules
docs/operations.md|## Upgrades
docs/operations.md|## Rollback
docs/operations.md|## Backup and restore
docs/operations.md|## Incident response
docs/release-checklist.md|## Accepted decisions
docs/release-checklist.md|## Release gates
docs/release-blockers.md|## Open blockers
docs/security/threat-model.md|## Invariants and their enforcement
docs/security/threat-model.md|## Residual risks
SECTIONS

# Production runs only on Kata; gVisor is never a hosted fallback.
assert_contains "${INSTALL}" 'Production sandbox nodes must run Kata'
assert_contains "${INSTALL}" 'gVisor is for credential-free local development only'
# shellcheck disable=SC2016 # The backticks are literal Markdown.
assert_contains "${COMPATIBILITY}" '`runc`'

# The checklist accounts for every accepted decision in the repository.
for adr in "${ROOT_DIR}"/docs/adr/*.md; do
  name="$(basename "${adr}")"
  grep -Fq "adr/${name}" "${ROOT_DIR}/${CHECKLIST}" || fail "${CHECKLIST} does not list ${name}"
done

# Every open blocker is tracked by an issue, with an owner and a status.
rows="$(grep -E '^\| (B|R)[0-9]+ ' "${ROOT_DIR}/${BLOCKERS}" || true)"
[[ -n "${rows}" ]] || fail 'the blocker register lists nothing'
while IFS= read -r row; do
  [[ "${row}" =~ \[#[0-9]+\]\(https://github\.com/petal-labs/tahiti/issues/[0-9]+\) ]] ||
    fail "a blocker has no tracking issue: ${row}"
  [[ "$(awk -F'|' '{print NF}' <<<"${row}")" -ge 7 ]] || fail "a blocker row is incomplete: ${row}"
done <<<"${rows}"
assert_contains "${BLOCKERS}" 'control-plane service'

# No real secret appears in documentation, deploy assets, or scripts.
secret_patterns='-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{32,}|eyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}'
if grep -R -E -n -- "${secret_patterns}" "${ROOT_DIR}/docs" "${ROOT_DIR}/deploy" "${ROOT_DIR}/scripts" "${ROOT_DIR}/README.md"; then
  fail 'documentation or deploy assets contain a credential'
fi

# Commands an operator copies never take an insecure production shortcut.
insecure='--kubelet-insecure-tls|insecure-skip-tls-verify|--insecure([^-]|$)|curl[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh|chmod[[:space:]]+(-R[[:space:]]+)?777|privileged:[[:space:]]*true|allowPrivilegeEscalation:[[:space:]]*true|hostPath:|--ignore-unfixed|setenforce[[:space:]]+0|--no-verify'
fenced() {
  awk '/^```/ { inside = !inside; next } inside { print FILENAME ":" FNR ": " $0 }' "$1"
}
for file in "${OPERATOR_FILES[@]}"; do
  if fenced "${ROOT_DIR}/${file}" | grep -E -- "${insecure}"; then
    fail "${file} shows an insecure command"
  fi
done
# The install verifier's `refused` lines are probes the cluster must refuse
# at admission (ADR-060), not shortcuts, so only they are exempt.
for file in "${DEPLOY_SCRIPTS[@]}"; do
  if grep -n -E -- "${insecure}" "${ROOT_DIR}/${file}" |
    grep -v -E '^[0-9]+:refused tahiti-[a-z-]+ [a-z-]+ '"'"; then
    fail "${file} takes an insecure shortcut"
  fi
done

# A fresh cluster built from the guide passed conformance and the default check.
jq -e '.passed == true' "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'the fresh install did not pass'
jq -e '[.steps[] | select(.outcome != "passed")] | length == 0' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'a fresh-install step did not pass'
for step in default_install kata_qualification threat_probes red_team recovery; do
  jq -e --arg step "${step}" '[.steps[].step] | index($step) != null' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
    fail "the fresh install did not run ${step}"
done

assert_contains README.md './tests/release_docs_contract.sh'
assert_contains README.md 'docs/install.md'

printf 'release documentation contract passed\n'
