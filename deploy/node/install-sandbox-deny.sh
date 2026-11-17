#!/usr/bin/env bash
# Installs the Tahiti deny-all baseline (ADR-018) on a sandbox node. Run as
# root on the node with the node's pod CIDRs and pod interface globs:
#
#   install-sandbox-deny.sh --pod-cidr 10.244.3.0/24 --pod-cidr fd00:10:244:3::/64 \
#     --pod-interface 'veth*'
#
# Nothing is installed unless the ruleset renders and parses. With
# TAHITI_INSTALL_ROOT set, files are staged under that directory and no unit
# is started. After a successful install, label and taint the node as printed.
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SOURCE_DIR
ROOT="${TAHITI_INSTALL_ROOT:-/}"
readonly ROOT

fail() {
  printf 'install-sandbox-deny: %s\n' "$1" >&2
  exit 1
}

ruleset="$(mktemp)"
trap 'rm -f "${ruleset}"' EXIT
"${SOURCE_DIR}/render-sandbox-deny.sh" "$@" >"${ruleset}" || fail 'invalid arguments'
nft -c -f "${ruleset}" || fail 'rendered ruleset does not parse'

install -d -m 0755 "${ROOT}/etc/tahiti" "${ROOT}/usr/local/lib/tahiti" \
  "${ROOT}/etc/systemd/system/kubelet.service.d"
install -m 0644 "${ruleset}" "${ROOT}/etc/tahiti/sandbox-deny.nft"
install -m 0755 "${SOURCE_DIR}/verify-sandbox-deny.sh" \
  "${ROOT}/usr/local/lib/tahiti/verify-sandbox-deny.sh"
for unit in tahiti-sandbox-deny.service tahiti-sandbox-deny-check.service \
  tahiti-sandbox-deny-check.timer; do
  install -m 0644 "${SOURCE_DIR}/${unit}" "${ROOT}/etc/systemd/system/${unit}"
done
install -m 0644 "${SOURCE_DIR}/10-tahiti-sandbox-deny.conf" \
  "${ROOT}/etc/systemd/system/kubelet.service.d/10-tahiti-sandbox-deny.conf"

if [[ "${ROOT}" == / ]]; then
  systemctl daemon-reload
  systemctl enable --now tahiti-sandbox-deny.service tahiti-sandbox-deny-check.timer
  /usr/local/lib/tahiti/verify-sandbox-deny.sh || fail 'loaded ruleset did not verify'
  printf 'Baseline loaded and verified. Now run:\n'
  printf '  kubectl taint node %s tahiti.dev/sandbox=true:NoSchedule\n' "$(hostname)"
  printf '  kubectl label node %s tahiti.dev/network-baseline=v1\n' "$(hostname)"
else
  printf 'Staged under %s\n' "${ROOT}"
fi
