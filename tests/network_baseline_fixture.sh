#!/usr/bin/env bash
# Proves the node deny-all ruleset against a guest fixture. Requires Linux,
# root, nftables, iproute2, and python3. Usage:
#   sudo tests/network_baseline_fixture.sh <path-to-tahiti-egress-probe>
#
# The fixture is a network namespace wired to the host the way a CNI wires a
# pod: a veth pair, forwarding, and masquerading to the internet. The host
# also emulates node-local services, including DNS and the metadata address.
# A control run must reach every target before the ruleset is loaded, so a
# broken fixture cannot pass as "denied".
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
PROBE="$1"
readonly PROBE
readonly NS=tahiti-guest HOST_IF=tahiti-h0 GUEST_IF=tahiti-g0
readonly HOST_V4=10.244.7.1 GUEST_V4=10.244.7.2 POD_V4=10.244.7.0/24
readonly HOST_V6=fd00:7a::1 GUEST_V6=fd00:7a::2 POD_V6=fd00:7a::/64
readonly METADATA=169.254.169.254

fail() {
  printf 'network baseline fixture failed: %s\n' "$1" >&2
  exit 1
}

cleanup() {
  nft delete table inet tahiti_sandbox_deny 2>/dev/null || true
  nft delete table bridge tahiti_sandbox_deny 2>/dev/null || true
  nft delete table ip tahiti_fixture_nat 2>/dev/null || true
  ip netns delete "${NS}" 2>/dev/null || true
  if [[ -n "${HOST_ACCEPTS:-}" ]]; then
    for direction in -i -o; do
      iptables -D FORWARD "${direction}" "${HOST_IF}" -j ACCEPT 2>/dev/null || true
      ip6tables -D FORWARD "${direction}" "${HOST_IF}" -j ACCEPT 2>/dev/null || true
    done
  fi
  ip link delete tahiti-meta 2>/dev/null || true
  ip netns delete tahiti-pod-a 2>/dev/null || true
  ip netns delete tahiti-pod-b 2>/dev/null || true
  ip link delete tahiti-br0 2>/dev/null || true
  ip netns delete tahiti-proxy 2>/dev/null || true
  ip link delete tahiti-x0 2>/dev/null || true
  ip netns delete tahiti-manager 2>/dev/null || true
  ip link delete tahiti-m0 2>/dev/null || true
  ip netns delete tahiti-other 2>/dev/null || true
  ip link delete tahiti-o0 2>/dev/null || true
  ip netns delete tahiti-guest2 2>/dev/null || true
  ip link delete tahiti-h1 2>/dev/null || true
  iptables -D FORWARD -o tahiti-h1 -j ACCEPT 2>/dev/null || true
  # Word splitting is intended: LISTENERS holds several PIDs.
  # shellcheck disable=SC2086
  [[ -n "${LISTENERS:-}" ]] && kill ${LISTENERS} 2>/dev/null || true
}
trap cleanup EXIT

[[ "$(id -u)" == 0 ]] || fail 'run as root'
[[ -x "${PROBE}" ]] || fail 'probe binary is not executable'

# Guest fixture: a pod-like namespace on a veth pair.
ip netns add "${NS}"
ip link add "${HOST_IF}" type veth peer name "${GUEST_IF}"
ip link set "${GUEST_IF}" netns "${NS}"
ip addr add "${HOST_V4}/24" dev "${HOST_IF}"
ip -6 addr add "${HOST_V6}/64" dev "${HOST_IF}" nodad
ip link set "${HOST_IF}" up
ip netns exec "${NS}" ip link set lo up
ip netns exec "${NS}" ip addr add "${GUEST_V4}/24" dev "${GUEST_IF}"
ip netns exec "${NS}" ip -6 addr add "${GUEST_V6}/64" dev "${GUEST_IF}" nodad
ip netns exec "${NS}" ip link set "${GUEST_IF}" up
ip netns exec "${NS}" ip route add default via "${HOST_V4}"
ip netns exec "${NS}" ip -6 route add default via "${HOST_V6}"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nft -f - <<EOF
table ip tahiti_fixture_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr ${POD_V4} oifname != "${HOST_IF}" masquerade
  }
}
EOF

# Like a CNI, admit the fixture's forwarded traffic past host firewalls that
# default to dropping it (Docker sets the iptables FORWARD policy to DROP).
# These accepts stay in place under the ruleset: its drops are final anyway.
if command -v iptables >/dev/null 2>&1; then
  iptables -I FORWARD 1 -i "${HOST_IF}" -j ACCEPT
  iptables -I FORWARD 1 -o "${HOST_IF}" -j ACCEPT
  ip6tables -I FORWARD 1 -i "${HOST_IF}" -j ACCEPT
  ip6tables -I FORWARD 1 -o "${HOST_IF}" -j ACCEPT
  HOST_ACCEPTS=1
fi

# Node-local services: DNS on both families, a TCP service, and metadata.
ip link add tahiti-meta type dummy
ip addr add "${METADATA}/32" dev tahiti-meta
ip link set tahiti-meta up
python3 "${ROOT_DIR}/tests/support/node_services.py" "${HOST_V4}" "${HOST_V6}" "${METADATA}" &
LISTENERS=$!
sleep 1

TARGETS=(
  --tcp 1.1.1.1:443 --udp-dns 1.1.1.1:53 --udp-dns 8.8.8.8:53
  --tcp "${HOST_V4}:8053" --tcp "[${HOST_V6}]:8053"
  --udp-dns "${HOST_V4}:53" --udp-dns "[${HOST_V6}]:53"
  --tcp "${METADATA}:80"
  --raw-icmp "${HOST_V4}" --raw-icmp "${HOST_V6}"
)
probe() {
  ip netns exec "${NS}" "${PROBE}" --timeout-ms 1500 "$@"
}

echo '== control: every target is reachable without the ruleset'
probe --expect reachable "${TARGETS[@]}" || fail 'fixture cannot reach its control targets'

echo '== invalid input fails closed and installs nothing'
for bad in '--pod-cidr 10.244.7.0/33' '--pod-cidr 10.244.7.0/24;flush ruleset' \
  '--pod-cidr 10.244.7.0/24 --pod-interface veth*;x' '--pod-interface tahiti-h0'; do
  # shellcheck disable=SC2086
  if output="$("${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" ${bad} 2>/dev/null)"; then
    fail "renderer accepted: ${bad}"
  fi
  [[ -z "${output}" ]] || fail "renderer printed a partial ruleset for: ${bad}"
done

echo '== address layer alone: CIDR rules deny every routed class'
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" | nft -f -
probe --expect denied "${TARGETS[@]}" || fail 'the CIDR rules alone let a target through'

echo '== enforcement: load the shipped ruleset'
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" \
  --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" --pod-interface 'tahiti-h*' | nft -f -
probe --expect denied "${TARGETS[@]}" || fail 'a target was reachable through the ruleset'
probe --expect denied --timeout-ms 1500 --defaults ||
  fail 'a default public, metadata, or DNS target was reachable'

echo '== link-local: node services stay unreachable over fe80::'
HOST_LL="$(ip -6 addr show dev "${HOST_IF}" scope link | awk '/inet6/ {split($2, a, "/"); print a[1]; exit}')"
[[ -n "${HOST_LL}" ]] || fail 'host link-local address missing'
ip netns exec "${NS}" python3 - "${HOST_LL}" "${GUEST_IF}" <<'EOF' || fail 'link-local bypass reached the node'
import socket, sys
address, interface = sys.argv[1], sys.argv[2]
sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
sock.settimeout(1.5)
try:
    sock.connect((address, 8053, 0, socket.if_nametoindex(interface)))
except (TimeoutError, OSError) as error:
    if isinstance(error, ConnectionRefusedError):
        sys.exit(1)
    sys.exit(0)
sys.exit(1)
EOF

echo '== reload is atomic and idempotent'
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" \
  --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" --pod-interface 'tahiti-h*' | nft -f -
[[ "$(nft list tables | grep -c tahiti_sandbox_deny)" == 2 ]] || fail 'reload duplicated tables'
probe --expect denied "${TARGETS[@]}" || fail 'reload opened a gap'

echo '== verifier accepts the loaded ruleset and rejects tampering'
VERIFY="${ROOT_DIR}/deploy/node/verify-sandbox-deny.sh"
RULESET="$(mktemp)"
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" \
  --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" --pod-interface 'tahiti-h*' >"${RULESET}"
export TAHITI_RULESET="${RULESET}"
"${VERIFY}" || fail 'verifier rejected the shipped ruleset'
handle="$(nft -a list chain inet tahiti_sandbox_deny input | awk '/drop/ {print $NF; exit}')"
nft delete rule inet tahiti_sandbox_deny input handle "${handle}"
if "${VERIFY}" 2>/dev/null; then fail 'verifier accepted a ruleset with a removed rule'; fi
nft -f "${RULESET}"
nft insert rule inet tahiti_sandbox_deny forward ip saddr @sandbox_v4 accept
if "${VERIFY}" 2>/dev/null; then fail 'verifier accepted a ruleset with an allow rule'; fi
nft -f "${RULESET}"
nft add element inet tahiti_sandbox_deny sandbox_v4 '{ 192.0.2.0/24 }'
nft delete element inet tahiti_sandbox_deny sandbox_v4 "{ ${POD_V4} }"
if "${VERIFY}" 2>/dev/null; then fail 'verifier accepted a changed address set'; fi

echo '== repair reloads the pinned ruleset after an external flush'
nft delete table inet tahiti_sandbox_deny
"${VERIFY}" --repair || fail 'repair did not restore the ruleset'
"${VERIFY}" || fail 'repaired ruleset does not verify'
probe --expect denied "${TARGETS[@]}" || fail 'repaired ruleset let a target through'

echo '== installer stages files only after the ruleset validates'
STAGE="$(mktemp -d)"
if TAHITI_INSTALL_ROOT="${STAGE}" "${ROOT_DIR}/deploy/node/install-sandbox-deny.sh" \
  --pod-cidr 10.0.0.0/33 2>/dev/null; then
  fail 'installer accepted an invalid CIDR'
fi
[[ -z "$(find "${STAGE}" -type f)" ]] || fail 'a rejected install left files behind'
TAHITI_INSTALL_ROOT="${STAGE}" "${ROOT_DIR}/deploy/node/install-sandbox-deny.sh" \
  --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" --pod-interface 'tahiti-h*' >/dev/null
for staged in etc/tahiti/sandbox-deny.nft usr/local/lib/tahiti/verify-sandbox-deny.sh \
  etc/systemd/system/tahiti-sandbox-deny.service \
  etc/systemd/system/tahiti-sandbox-deny-check.service \
  etc/systemd/system/tahiti-sandbox-deny-check.timer \
  etc/systemd/system/kubelet.service.d/10-tahiti-sandbox-deny.conf; do
  [[ -f "${STAGE}/${staged}" ]] || fail "installer did not stage ${staged}"
done
grep -Fq 'Requires=tahiti-sandbox-deny.service' \
  "${STAGE}/etc/systemd/system/kubelet.service.d/10-tahiti-sandbox-deny.conf" ||
  fail 'kubelet does not require the ruleset'
nft -c -f "${STAGE}/etc/tahiti/sandbox-deny.nft" || fail 'staged ruleset does not parse'

echo '== removal is detected: the probe fails once the ruleset is gone'
nft delete table inet tahiti_sandbox_deny
nft delete table bridge tahiti_sandbox_deny
if probe --expect denied "${TARGETS[@]}" >/dev/null; then
  fail 'probe did not detect the missing ruleset'
fi

echo '== bridged pods: lateral traffic between pods on one bridge is denied'
# With br_netfilter calling into the IP hooks, the inet table already drops
# bridged traffic. Turn that off so this stage proves the bridge table alone.
for knob in bridge-nf-call-iptables bridge-nf-call-ip6tables; do
  if [[ -w "/proc/sys/net/bridge/${knob}" ]]; then
    echo 0 >"/proc/sys/net/bridge/${knob}"
  fi
done
ip link add tahiti-br0 type bridge
ip link set tahiti-br0 up
for peer in a b; do
  ip netns add "tahiti-pod-${peer}"
  ip link add "tahiti-p${peer}" type veth peer name eth0 netns "tahiti-pod-${peer}"
  ip link set "tahiti-p${peer}" master tahiti-br0 up
  ip netns exec "tahiti-pod-${peer}" ip link set lo up
  ip netns exec "tahiti-pod-${peer}" ip link set eth0 up
done
ip netns exec tahiti-pod-a ip addr add 10.244.8.2/24 dev eth0
ip netns exec tahiti-pod-b ip addr add 10.244.8.3/24 dev eth0
ip netns exec tahiti-pod-b python3 -c '
import socket
s = socket.socket(); s.bind(("10.244.8.3", 8053)); s.listen(16)
while True: s.accept()[0].close()' &
LISTENERS="${LISTENERS} $!"
sleep 1
lateral() {
  ip netns exec tahiti-pod-a "${PROBE}" --timeout-ms 1500 "$@" \
    --tcp 10.244.8.3:8053 --raw-icmp 10.244.8.3
}
lateral --expect reachable || fail 'bridged control cannot reach its peer'
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr 10.244.8.0/24 | nft -f -
lateral --expect denied || fail 'a pod reached its bridged peer through the ruleset'
for peer in a b; do ip netns delete "tahiti-pod-${peer}"; done
ip link delete tahiti-br0

echo '== proxy exception: guests reach only the proxy range or address and port'
# An off-node proxy, routed through the host like any other destination.
ip netns add tahiti-proxy
ip link add tahiti-x0 type veth peer name eth0 netns tahiti-proxy
ip addr add 10.250.0.1/30 dev tahiti-x0
ip -6 addr add fd00:fa::1/64 dev tahiti-x0 nodad
ip link set tahiti-x0 up
ip netns exec tahiti-proxy ip link set lo up
ip netns exec tahiti-proxy ip addr add 10.250.0.2/30 dev eth0
ip netns exec tahiti-proxy ip -6 addr add fd00:fa::2/64 dev eth0 nodad
ip netns exec tahiti-proxy ip link set eth0 up
ip netns exec tahiti-proxy ip route add default via 10.250.0.1
ip netns exec tahiti-proxy ip -6 route add default via fd00:fa::1
# Arrivals on anything but TCP 3128 are logged, so one-way leaks are caught
# even when no reply could come back.
ARRIVALS="$(mktemp)"
ip netns exec tahiti-proxy python3 -c '
import socket, sys, threading
log = sys.argv[1]
def arrived(what):
    with open(log, "a") as f: f.write(what + "\n")
def tcp(family, address, port, logged):
    s = socket.socket(family); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((address, port)); s.listen(16)
    while True:
        s.accept()[0].close()
        if logged: arrived("tcp %d" % port)
def udp(address, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((address, port))
    while True:
        data, peer = s.recvfrom(512); arrived("udp %d" % port); s.sendto(data, peer)
for target, args in [(tcp, (socket.AF_INET, "10.250.0.2", 3128, False)),
                     (tcp, (socket.AF_INET, "10.250.0.2", 3129, True)),
                     (tcp, (socket.AF_INET6, "fd00:fa::2", 3128, False)),
                     (udp, ("10.250.0.2", 3128)), (udp, ("10.250.0.2", 3130))]:
    threading.Thread(target=target, args=args, daemon=True).start()
threading.Event().wait()' "${ARRIVALS}" &
LISTENERS="${LISTENERS} $!"
sleep 1
PROXY_OPEN=(--tcp 10.250.0.2:3128 --tcp '[fd00:fa::2]:3128')
PROXY_CLOSED=(--tcp 10.250.0.2:3129 --udp-dns 10.250.0.2:3128 --udp-dns 10.250.0.2:3130
  --raw-icmp 10.250.0.2)
nft delete table inet tahiti_sandbox_deny 2>/dev/null || true
nft delete table bridge tahiti_sandbox_deny 2>/dev/null || true
probe --expect reachable "${PROXY_OPEN[@]}" "${PROXY_CLOSED[@]}" ||
  fail 'proxy control targets are unreachable'
for bad in '10.250.0.2' '10.250.0.2:0' '10.250.0.2:70000' '[fd00:fa::2]' 'proxy.test:3128' \
  '10.250.0.2:3128;accept' '10.250.0.0/0:3128' '10.250.0.2/33:3128' '[fd00:fa::/0]:3128'; do
  if "${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" \
    --proxy "${bad}" >/dev/null 2>&1; then
    fail "renderer accepted proxy ${bad}"
  fi
done
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" \
  --pod-interface 'tahiti-h*' --proxy 10.250.0.0/30:3128 --proxy '[fd00:fa::2]:3128' >"${RULESET}"
nft -f "${RULESET}"
"${VERIFY}" || fail 'verifier rejected the ruleset with a proxy exception'
probe --expect reachable "${PROXY_OPEN[@]}" || fail 'the guest cannot reach its proxy'
: >"${ARRIVALS}"
probe --expect denied "${PROXY_CLOSED[@]}" "${TARGETS[@]}" ||
  fail 'the proxy exception admitted another port, protocol, or destination'
[[ ! -s "${ARRIVALS}" ]] || fail "packets reached the proxy host off its port: $(sort -u "${ARRIVALS}" | tr '\n' ' ')"
probe --expect denied --timeout-ms 1500 --defaults ||
  fail 'a direct path exists alongside the proxy'
ip netns delete tahiti-proxy
ip link delete tahiti-x0 2>/dev/null || true

echo '== manager exception: only the manager range reaches only the guest port'
# The tahiti service and some other workload, each off the sandbox node and
# routed through the host, and a guest helper listening on its port.
peer() {
  local ns="$1" host_if="$2" prefix="$3"
  ip netns add "${ns}"
  ip link add "${host_if}" type veth peer name eth0 netns "${ns}"
  ip addr add "${prefix}.1/30" dev "${host_if}"
  ip link set "${host_if}" up
  ip netns exec "${ns}" ip link set lo up
  ip netns exec "${ns}" ip addr add "${prefix}.2/30" dev eth0
  ip netns exec "${ns}" ip link set eth0 up
  ip netns exec "${ns}" ip route add default via "${prefix}.1"
}
peer tahiti-manager tahiti-m0 10.251.0
peer tahiti-other tahiti-o0 10.252.0
listen() {
  local ns="$1" address="$2"
  shift 2
  ip netns exec "${ns}" python3 -c '
import socket, sys, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[1], port)); s.listen(16)
    while True: s.accept()[0].close()
for port in sys.argv[2:]:
    threading.Thread(target=serve, args=(int(port),), daemon=True).start()
threading.Event().wait()' "${address}" "$@" &
  LISTENERS="${LISTENERS} $!"
}
listen "${NS}" "${GUEST_V4}" 7443 7444
listen tahiti-manager 10.251.0.2 7443
sleep 1
from() {
  local ns="$1"
  shift
  ip netns exec "${ns}" "${PROBE}" --timeout-ms 1500 "$@"
}
nft delete table inet tahiti_sandbox_deny 2>/dev/null || true
nft delete table bridge tahiti_sandbox_deny 2>/dev/null || true
from tahiti-manager --expect reachable --tcp "${GUEST_V4}:7443" --tcp "${GUEST_V4}:7444" ||
  fail 'manager control cannot reach the guest'
from tahiti-other --expect reachable --tcp "${GUEST_V4}:7443" || fail 'other control cannot reach the guest'
probe --expect reachable --tcp 10.251.0.2:7443 || fail 'guest control cannot reach the manager'
if "${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" \
  --manager 10.251.0.0/30 >/dev/null 2>&1; then
  fail 'renderer accepted a manager exception without pod interfaces'
fi
for bad in '0.0.0.0/0' '10.251.0.0/33' '10.251.0.0' 'fd00:fb::/0' '10.251.0.0/30;accept'; do
  if "${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" \
    --pod-interface 'tahiti-h*' --manager "${bad}" >/dev/null 2>&1; then
    fail "renderer accepted manager ${bad}"
  fi
done
# The manager range also covers the guest's own pod range: a sandbox pod is
# still never admitted as a manager.
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" --pod-cidr "${POD_V6}" \
  --pod-interface 'tahiti-h*' --manager 10.251.0.0/30 --manager 10.244.0.0/16 >"${RULESET}"
nft -f "${RULESET}"
"${VERIFY}" || fail 'verifier rejected the ruleset with a manager exception'
from tahiti-manager --expect reachable --tcp "${GUEST_V4}:7443" ||
  fail 'the manager cannot reach the guest helper'
from tahiti-manager --expect denied --tcp "${GUEST_V4}:7444" --raw-icmp "${GUEST_V4}" ||
  fail 'the manager exception admitted another port or protocol'
from tahiti-other --expect denied --tcp "${GUEST_V4}:7443" ||
  fail 'a source outside the manager range reached the guest helper'
probe --expect denied --tcp 10.251.0.2:7443 --tcp 10.251.0.2:22 "${TARGETS[@]}" ||
  fail 'the guest opened a connection through the manager exception'
probe --expect denied --timeout-ms 1500 --defaults ||
  fail 'a direct path exists alongside the manager exception'

echo '== forged manager source: a sandbox pod never passes as the manager'
# A second sandbox pod on the node, whose own netns counts every packet that
# reaches its guest port, and the first guest forging a manager address.
ip netns add tahiti-guest2
ip link add tahiti-h1 type veth peer name eth0 netns tahiti-guest2
ip addr add 10.244.9.1/24 dev tahiti-h1
ip link set tahiti-h1 up
ip netns exec tahiti-guest2 ip link set lo up
ip netns exec tahiti-guest2 ip addr add 10.244.9.2/24 dev eth0
ip netns exec tahiti-guest2 ip link set eth0 up
ip netns exec tahiti-guest2 ip route add default via 10.244.9.1
ip netns exec tahiti-guest2 nft -f - <<'EOF'
table inet tahiti_fixture_count {
  counter arrivals {}
  chain input { type filter hook input priority filter; policy accept; tcp dport 7443 counter name arrivals; }
}
EOF
ip netns exec "${NS}" ip addr add 10.251.0.3/32 dev "${GUEST_IF}"
# Without reverse-path filtering the host forwards a forged source, so only
# the ruleset can stop it.
for knob in all default "${HOST_IF}" tahiti-h1; do
  sysctl -qw "net.ipv4.conf.${knob}.rp_filter=0"
done
if command -v iptables >/dev/null 2>&1; then
  iptables -I FORWARD 1 -o tahiti-h1 -j ACCEPT
fi
forge() {
  ip netns exec "${NS}" python3 -c '
import socket
s = socket.socket(); s.settimeout(0.5); s.bind(("10.251.0.3", 0))
try: s.connect(("10.244.9.2", 7443))
except OSError: pass'
}
arrivals() {
  ip netns exec tahiti-guest2 nft list counter inet tahiti_fixture_count arrivals |
    awk '/packets/ {print $2}'
}
nft delete table inet tahiti_sandbox_deny 2>/dev/null || true
nft delete table bridge tahiti_sandbox_deny 2>/dev/null || true
forge
[[ "$(arrivals)" -gt 0 ]] || fail 'forged-source control never reached the second pod'
ip netns exec tahiti-guest2 nft reset counter inet tahiti_fixture_count arrivals >/dev/null
"${ROOT_DIR}/deploy/node/render-sandbox-deny.sh" --pod-cidr "${POD_V4}" --pod-cidr 10.244.9.0/24 \
  --pod-cidr "${POD_V6}" --pod-interface 'tahiti-h*' --manager 10.251.0.0/30 | nft -f -
forge
[[ "$(arrivals)" -eq 0 ]] || fail 'a sandbox pod forging a manager source reached another guest'
from tahiti-manager --expect reachable --tcp "${GUEST_V4}:7443" ||
  fail 'the manager lost the guest helper when forgery was blocked'

printf 'network baseline fixture passed\n'
