#!/usr/bin/env bash
# Phase 3 end-to-end gate: a guest behind the shipped node ruleset reaches
# HTTPS only through the real egress proxy. Requires Linux, root, nftables,
# iproute2, and python3. Usage:
#   sudo tests/phase3_gate_fixture.sh <phase3_gate binary> <tahiti-egress-probe binary>
#
# Topology: the guest namespace is wired like a CNI pod. The proxy namespace
# stands in for an off-node proxy and also hosts HTTPS upstreams on
# public-looking IPv4 and IPv6 addresses, which the host routes to it.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
GATE="$1"
PROBE="$2"
readonly GATE PROBE
readonly GUEST=tahiti-g3 PROXY=tahiti-p3
readonly POD_V4=10.244.9.0/24 POD_V6=fd00:9a::/64
readonly HOST_V4=10.244.9.1 GUEST_V4=10.244.9.2 HOST_V6=fd00:9a::1 GUEST_V6=fd00:9a::2
readonly PROXY_HOST=10.250.9.1 PROXY_V4=10.250.9.2 PROXY_HOST_V6=fd00:fb::1 PROXY_V6=fd00:fb::2
readonly PROXY_PORT=3128
readonly UPSTREAM_V4=93.184.215.14 UPSTREAM_V6=2606:2800:21f:cb07:6820:80da:af6b:8b2c

fail() {
  printf 'Phase 3 gate fixture failed: %s\n' "$1" >&2
  exit 1
}

STATE="$(mktemp -d)"
SERVER=''
cleanup() {
  [[ -n "${SERVER}" ]] && kill "${SERVER}" 2>/dev/null || true
  nft delete table inet tahiti_sandbox_deny 2>/dev/null || true
  nft delete table bridge tahiti_sandbox_deny 2>/dev/null || true
  for direction in -i -o; do
    iptables -D FORWARD "${direction}" tahiti-gh3 -j ACCEPT 2>/dev/null || true
    ip6tables -D FORWARD "${direction}" tahiti-gh3 -j ACCEPT 2>/dev/null || true
  done
  ip netns delete "${GUEST}" 2>/dev/null || true
  ip netns delete "${PROXY}" 2>/dev/null || true
}
trap cleanup EXIT

[[ "$(id -u)" == 0 ]] || fail 'run as root'
[[ -x "${GATE}" && -x "${PROBE}" ]] || fail 'gate and probe binaries are required'

# Guest: a pod-like namespace on a veth pair.
ip netns add "${GUEST}"
ip link add tahiti-gh3 type veth peer name eth0 netns "${GUEST}"
ip addr add "${HOST_V4}/24" dev tahiti-gh3
ip -6 addr add "${HOST_V6}/64" dev tahiti-gh3 nodad
ip link set tahiti-gh3 up
ip netns exec "${GUEST}" ip link set lo up
ip netns exec "${GUEST}" ip addr add "${GUEST_V4}/24" dev eth0
ip netns exec "${GUEST}" ip -6 addr add "${GUEST_V6}/64" dev eth0 nodad
ip netns exec "${GUEST}" ip link set eth0 up
ip netns exec "${GUEST}" ip route add default via "${HOST_V4}"
ip netns exec "${GUEST}" ip -6 route add default via "${HOST_V6}"

# Proxy: an off-node namespace that also hosts the "public" upstreams.
ip netns add "${PROXY}"
ip link add tahiti-ph3 type veth peer name eth0 netns "${PROXY}"
ip addr add "${PROXY_HOST}/30" dev tahiti-ph3
ip -6 addr add "${PROXY_HOST_V6}/64" dev tahiti-ph3 nodad
ip link set tahiti-ph3 up
ip netns exec "${PROXY}" ip link set lo up
ip netns exec "${PROXY}" ip addr add "${PROXY_V4}/30" dev eth0
ip netns exec "${PROXY}" ip -6 addr add "${PROXY_V6}/64" dev eth0 nodad
ip netns exec "${PROXY}" ip addr add "${UPSTREAM_V4}/32" dev lo
ip netns exec "${PROXY}" ip -6 addr add "${UPSTREAM_V6}/128" dev lo nodad
ip netns exec "${PROXY}" ip link set eth0 up
ip netns exec "${PROXY}" ip route add default via "${PROXY_HOST}"
ip netns exec "${PROXY}" ip -6 route add default via "${PROXY_HOST_V6}"
ip route add "${UPSTREAM_V4}/32" via "${PROXY_V4}"
ip -6 route add "${UPSTREAM_V6}/128" via "${PROXY_V6}"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
# Like a CNI, admit the fixture's forwarding past host FORWARD drop policies.
if command -v iptables >/dev/null 2>&1; then
  for direction in -i -o; do
    iptables -I FORWARD 1 "${direction}" tahiti-gh3 -j ACCEPT
    ip6tables -I FORWARD 1 "${direction}" tahiti-gh3 -j ACCEPT
  done
fi

start_proxy() {
  rm -f "${STATE}/bundle.json" "${STATE}/audit.log" "${STATE}/ready"
  ip netns exec "${PROXY}" "${GATE}" serve --state-dir "${STATE}" \
    --listen "${PROXY_V4}:${PROXY_PORT}" --upstream-v4 "${UPSTREAM_V4}" \
    --upstream-v6 "${UPSTREAM_V6}" "$@" &
  SERVER=$!
  for _attempt in $(seq 1 100); do
    [[ -f "${STATE}/ready" ]] && return 0
    sleep 0.1
  done
  fail 'the proxy did not start'
}

stop_proxy() {
  kill "${SERVER}" 2>/dev/null || true
  wait "${SERVER}" 2>/dev/null || true
  SERVER=''
}

check() {
  ip netns exec "${GUEST}" "${GATE}" check --bundle "${STATE}/bundle.json" \
    --proxy "${PROXY_V4}:${PROXY_PORT}" --upstream-v4 "${UPSTREAM_V4}" \
    --upstream-v6 "${UPSTREAM_V6}" "$@"
}

echo '== control: without the ruleset the direct path is open, so the gate must fail'
start_proxy
if check >"${STATE}/control.out"; then
  fail 'the gate passed with an open direct path'
fi
grep -q '"check":"direct_ipv4","passed":false' "${STATE}/control.out" ||
  fail 'the control did not detect the direct path'
stop_proxy

echo '== enforcement: the shipped ruleset with only the proxy exception'
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" \
  --pod-interface 'tahiti-gh*' --proxy "${PROXY_V4}:${PROXY_PORT}" | nft -f -

echo '== end to end: authorized HTTPS only through the proxy'
start_proxy
check | tee "${STATE}/checks.out" || fail 'an end-to-end check failed'
ip netns exec "${GUEST}" "${PROBE}" --expect denied --timeout-ms 1500 --defaults \
  --tcp "${UPSTREAM_V4}:443" --tcp "[${UPSTREAM_V6}]:443" --udp-dns "${PROXY_V4}:53" >/dev/null ||
  fail 'a direct, DNS, or IPv6 path exists beside the proxy'
stop_proxy

echo '== audit: every decision class was recorded'
for decision in Allowed DeniedByPolicy DeniedIpLiteral DeniedUnsafeAddress RedirectAllowed \
  RedirectDenied ProtocolDenied QuotaExceeded RequestStarted RequestCompleted; do
  grep -q "decision: ${decision}," "${STATE}/audit.log" || fail "no ${decision} record"
done
if grep -Eq 'SECRET|PRIVATE-CONTENT' "${STATE}/audit.log"; then
  fail 'the audit log contains secrets or response content'
fi

echo '== fault: without audit, authorized HTTPS fails closed'
start_proxy --failing-audit
if check --only authorized >/dev/null; then
  fail 'authorized HTTPS succeeded without an audit record'
fi
stop_proxy

printf 'Phase 3 gate fixture passed\n'
