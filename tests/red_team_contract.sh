#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'cross-tenant red-team contract failed: %s\n' "$1" >&2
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

readonly REGISTRY=security/red-team.json
readonly CI=.github/workflows/ci.yml
readonly DOC=docs/security/red-team.md
readonly ADR=docs/adr/045-cross-tenant-red-team.md
readonly INJECTED=crates/tahiti-red-team/tests/injected_vulnerabilities.rs

for file in \
  crates/tahiti-red-team/Cargo.toml \
  crates/tahiti-red-team/src/main.rs \
  crates/tahiti-red-team/tests/red_team_suite.rs \
  "${INJECTED}" \
  "${REGISTRY}" \
  "${DOC}" \
  "${ADR}"; do
  assert_file "${file}"
done

# Every threat area has a registered, enabled probe with a stable ID. Each
# probe is documented and proven to fail on an injected vulnerability.
while read -r id category constructor; do
  assert_contains "${REGISTRY}" "\"id\": \"${id}\", \"category\": \"${category}\", \"enabled\": true"
  assert_contains "${DOC}" "\`${id}\`"
  assert_contains "${INJECTED}" "${constructor}("
done <<'PROBES'
RT-FS-001 filesystem filesystem::probe
RT-NET-001 network network::network_probe
RT-SSRF-001 ssrf network::ssrf_probe
RT-CRED-001 credentials credentials::probe
RT-BROWSER-001 browser browser::probe
RT-LEASE-001 leases leases::probe
RT-LEASE-002 leases leases::oracle_probe
RT-AUDIT-001 audit audit::probe
RT-RUNTIME-001 runtime cluster::runtime_probe
RT-NODE-001 node cluster::node_probe
PROBES

if grep -Fq '"enabled": false' "${ROOT_DIR}/${REGISTRY}"; then
  fail 'a red-team probe is disabled'
fi
[[ "$(grep -c '"id": "RT-' "${ROOT_DIR}/${REGISTRY}")" -eq 10 ]] ||
  fail 'the registry must list exactly the ten documented probes'

# The suite blocks CI from the Unit tests job, by its own step.
grep -A1 -F 'name: Run cross-tenant red-team suite' "${ROOT_DIR}/${CI}" |
  grep -Fq 'cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json' ||
  fail 'CI does not run the red-team suite'
assert_contains "${CI}" './tests/red_team_contract.sh'

# Probes and their adapters never write to the logs.
if grep -R -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' \
  "${ROOT_DIR}/crates/tahiti-red-team/src"; then
  fail 'red-team code writes to the logs'
fi

assert_contains "${ADR}" 'Status: Accepted'
assert_contains README.md './tests/red_team_contract.sh'
assert_contains README.md 'cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json'

printf 'cross-tenant red-team contract passed\n'
