#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'network baseline contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in \
  deploy/node/render-sandbox-deny.sh deploy/node/verify-sandbox-deny.sh \
  deploy/node/install-sandbox-deny.sh deploy/node/tahiti-sandbox-deny.service \
  deploy/node/tahiti-sandbox-deny-check.service deploy/node/tahiti-sandbox-deny-check.timer \
  deploy/node/10-tahiti-sandbox-deny.conf deploy/images/egress-probe/Containerfile \
  tests/network_baseline_fixture.sh crates/tahiti-driver-k8s/tests/live_egress.rs \
  docs/adr/018-node-network-baseline.md docs/network-baseline.md; do
  assert_file "${file}"
done

RENDER=deploy/node/render-sandbox-deny.sh
# The baseline denies. Its only allow rules are the two proxy exception
# templates, TCP to exactly the proxy address or range and port, never a
# sandbox pod, and established replies from it (ADR-019, ADR-059), and the two manager exception templates, TCP
# from a manager range that is not a sandbox pod to exactly the guest port
# and established replies to it (ADR-058).
if grep -Eq '\bjump\b|\bgoto\b' "${ROOT_DIR}/${RENDER}"; then
  fail 'the baseline ruleset contains a jump or goto rule'
fi
allows="$(grep -E '\baccept\b' "${ROOT_DIR}/${RENDER}" | grep -cv 'policy accept' || true)"
# shellcheck disable=SC2016 # literal template text, not expansions
for template in 'daddr ${address} ${family} daddr != @${set} tcp dport ${port} accept' \
  'saddr ${address} ${family} saddr != @${set} tcp sport ${port} ct state established accept'; do
  [[ "$(grep -cF -- "${template}" "${ROOT_DIR}/${RENDER}")" == 1 ]] ||
    fail 'the proxy exception template changed'
done
# shellcheck disable=SC2016 # literal template text, not expansions
for template in '${family} saddr $2 ${family} saddr != @${set} ${family} daddr @${set} tcp dport ${GUEST_PORT} accept' \
  '${family} daddr $2 ${family} daddr != @${set} ${family} saddr @${set} tcp sport ${GUEST_PORT} ct state established accept'; do
  [[ "$(grep -cF -- "${template}" "${ROOT_DIR}/${RENDER}")" == 1 ]] ||
    fail 'the manager exception template changed'
done
assert_contains "${RENDER}" 'readonly GUEST_PORT=7443'
# New connections to the guest follow the pod-interface drops, so a forged
# manager source from a sandbox pod is dropped first (ADR-058).
# shellcheck disable=SC2016 # literal template text, not expansions
assert_contains "${RENDER}" '${proxy_rules}${manager_replies}${interface_rules}${manager_rules}'
assert_contains "${RENDER}" "--manager requires --pod-interface"
assert_contains crates/tahiti-driver-k8s/src/guest.rs 'pub const GUEST_PORT: u16 = 7443;'
[[ "${allows}" == 4 ]] ||
  fail 'the baseline ruleset allows something other than the proxy and manager exceptions'
for rule in 'ip saddr @sandbox_v4 drop' 'ip6 saddr @sandbox_v6 drop' \
  'ip daddr @sandbox_v4 drop' 'ip6 daddr @sandbox_v6 drop' 'chain input' \
  'table bridge tahiti_sandbox_deny'; do
  assert_contains "${RENDER}" "${rule}"
done

assert_contains deploy/node/10-tahiti-sandbox-deny.conf 'Requires=tahiti-sandbox-deny.service'
assert_contains deploy/node/tahiti-sandbox-deny.service 'ExecStartPost=/usr/local/lib/tahiti/verify-sandbox-deny.sh'
assert_contains deploy/node/verify-sandbox-deny.sh 'unshare --net'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"nodeSelector": {NETWORK_BASELINE_LABEL: NETWORK_BASELINE_VERSION}'
assert_contains .github/workflows/ci.yml 'name: Network deny-all baseline'
assert_contains .github/workflows/ci.yml 'sudo tests/network_baseline_fixture.sh'
assert_contains docs/adr/018-node-network-baseline.md 'DG-04'

if grep -Eq '@sha256:[0-9a-f]{64}' "${ROOT_DIR}/deploy/images/egress-probe/Containerfile"; then
  if grep -E '^FROM' "${ROOT_DIR}/deploy/images/egress-probe/Containerfile" | grep -vq '@sha256:'; then
    fail 'probe image base is not digest-pinned'
  fi
else
  fail 'probe image base is not digest-pinned'
fi

printf 'network baseline contract passed\n'
