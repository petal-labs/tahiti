#!/usr/bin/env bash
# Renders the Tahiti sandbox-node deny-all nftables ruleset (ADR-018) to
# standard output. Nothing is printed unless every input is valid.
#
#   render-sandbox-deny.sh --pod-cidr <cidr> [--pod-cidr <cidr>]...
#                          [--pod-interface <glob>]... [--proxy <ip[/len]:port>]...
#                          [--manager <cidr>]...
#
# --pod-cidr        The node's pod address ranges, IPv4 and IPv6. Required.
# --pod-interface   Host-side pod interface name globs, for example 'veth*',
#                   'cali*', 'lxc*', or the CNI bridge 'cni0'. Matching by
#                   interface also covers IPv6 link-local traffic, which no
#                   pod CIDR contains.
# --proxy           The authenticated egress proxy (ADR-019), as an IPv4
#                   'a.b.c.d:port' or IPv6 '[addr]:port' literal, or the pod
#                   range of the nodes it runs on, 'a.b.c.d/len:port' or
#                   '[addr/len]:port', when it runs in the tahiti service's
#                   pod (ADR-059); at most four. The proxy must run off
#                   sandbox nodes, and a range never admits a sandbox pod.
# --manager         The pod address ranges of the nodes the tahiti service
#                   runs on, which must not be sandbox nodes; at most four
#                   (ADR-058). Only these may open TCP to the guest helper
#                   port of a sandbox pod. Requires --pod-interface: only the
#                   interface match stops a sandbox pod that forges a manager
#                   source address.
#
# The ruleset drops every packet from or to a sandbox pod in the forward
# hook, and every packet from a sandbox pod to the node in the input hook,
# for all protocols and both families, including bridged traffic between
# pods. A drop in any base chain is final, so other tables such as CNI or
# kube-proxy rules cannot re-admit the traffic. Its only allow rules are the
# proxy exceptions, TCP from a sandbox pod to exactly the proxy address and
# port and established replies from it, and the manager exceptions, TCP from
# a manager range to exactly the guest port of a sandbox pod and established
# replies to it. A sandbox pod is never a manager, even inside a manager
# range or with a forged manager source.
set -euo pipefail

readonly VERSION=v1
# The guest helper's port in every leased sandbox (ADR-058).
readonly GUEST_PORT=7443

fail() {
  printf 'render-sandbox-deny: %s\n' "$1" >&2
  exit 2
}

valid_ipv4_cidr() {
  local address prefix octet
  [[ "$1" =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})/([0-9]{1,2})$ ]] || return 1
  address="${BASH_REMATCH[1]}"
  prefix="${BASH_REMATCH[3]}"
  ((10#${prefix} <= 32)) || return 1
  IFS=. read -r -a octets <<<"${address}"
  for octet in "${octets[@]}"; do
    ((10#${octet} <= 255)) || return 1
  done
}

valid_ipv6_cidr() {
  [[ "$1" =~ ^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}/([0-9]{1,3})$ ]] || return 1
  ((10#${BASH_REMATCH[2]} <= 128))
}

valid_ipv4_address() {
  valid_ipv4_cidr "$1/32"
}

valid_port() {
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535))
}

ipv4=()
ipv6=()
interfaces=()
proxy_rules=''
proxies=0
manager_rules=''
manager_replies=''
managers=0
while (($# > 0)); do
  [[ $# -ge 2 ]] || fail "$1 needs a value"
  case "$1" in
    --pod-cidr)
      if valid_ipv4_cidr "$2"; then
        ipv4+=("$2")
      elif valid_ipv6_cidr "$2"; then
        ipv6+=("$2")
      else
        fail 'invalid --pod-cidr'
      fi
      ;;
    --proxy)
      # Capture before validating: the validators overwrite BASH_REMATCH.
      if [[ "$2" =~ ^([0-9.]+)(/[0-9]+)?:([0-9]+)$ ]]; then
        address="${BASH_REMATCH[1]}${BASH_REMATCH[2]:-/32}" port="${BASH_REMATCH[3]}"
        family=ip set=sandbox_v4
        valid_ipv4_cidr "${address}" || fail 'invalid --proxy'
      elif [[ "$2" =~ ^\[([0-9a-fA-F:]+)(/[0-9]+)?\]:([0-9]+)$ ]]; then
        address="${BASH_REMATCH[1]}${BASH_REMATCH[2]:-/128}" port="${BASH_REMATCH[3]}"
        family=ip6 set=sandbox_v6
        valid_ipv6_cidr "${address}" || fail 'invalid --proxy'
      else
        fail 'invalid --proxy'
      fi
      [[ "${address##*/}" =~ ^0+$ ]] && fail 'invalid --proxy'
      valid_port "${port}" || fail 'invalid --proxy'
      port="$((10#${port}))"
      ((++proxies <= 4)) || fail 'at most four --proxy values'
      proxy_rules+="    ${family} saddr @${set} ${family} daddr ${address} ${family} daddr != @${set} tcp dport ${port} accept"$'\n'
      proxy_rules+="    ${family} daddr @${set} ${family} saddr ${address} ${family} saddr != @${set} tcp sport ${port} ct state established accept"$'\n'
      ;;
    --manager)
      if valid_ipv4_cidr "$2"; then
        family=ip set=sandbox_v4
      elif valid_ipv6_cidr "$2"; then
        family=ip6 set=sandbox_v6
      else
        fail 'invalid --manager'
      fi
      [[ "${2##*/}" =~ ^0+$ ]] && fail 'invalid --manager'
      ((++managers <= 4)) || fail 'at most four --manager values'
      manager_rules+="    ${family} saddr $2 ${family} saddr != @${set} ${family} daddr @${set} tcp dport ${GUEST_PORT} accept"$'\n'
      manager_replies+="    ${family} daddr $2 ${family} daddr != @${set} ${family} saddr @${set} tcp sport ${GUEST_PORT} ct state established accept"$'\n'
      ;;
    --pod-interface)
      [[ "$2" =~ ^[A-Za-z0-9_.-]{1,14}\*?$ ]] || fail 'invalid --pod-interface'
      interfaces+=("$2")
      ;;
    *) fail 'unknown argument' ;;
  esac
  shift 2
done
((${#ipv4[@]} + ${#ipv6[@]} > 0)) || fail 'at least one --pod-cidr is required'
# Replies leave through a pod interface, so they precede the interface
# drops. New connections to the guest port follow them, so a packet from a
# pod interface, whatever source it claims, is dropped first.
((managers == 0 || ${#interfaces[@]} > 0)) || fail '--manager requires --pod-interface'

join() {
  local IFS=,
  printf '%s' "$*"
}

# An unused family still gets a set; it simply never matches.
address_set() {
  local name="$1" type="$2"
  shift 2
  local elements=''
  if (($# > 0)); then
    elements=" elements = { $(join "$@") };"
  fi
  printf 'set %s { type %s; flags interval;%s }' "${name}" "${type}" "${elements}"
}
v4_set="$(address_set sandbox_v4 ipv4_addr ${ipv4[@]+"${ipv4[@]}"})"
v6_set="$(address_set sandbox_v6 ipv6_addr ${ipv6[@]+"${ipv6[@]}"})"

interface_rules=''
for interface in ${interfaces[@]+"${interfaces[@]}"}; do
  interface_rules+="    iifname \"${interface}\" drop"$'\n'
done
bridge_interface_rules=''
for interface in ${interfaces[@]+"${interfaces[@]}"}; do
  bridge_interface_rules+="    iifname \"${interface}\" meta protocol { ip, ip6 } drop"$'\n'
  bridge_interface_rules+="    oifname \"${interface}\" meta protocol { ip, ip6 } drop"$'\n'
done

# Declaring then deleting each table makes the load an atomic replacement
# that works whether or not the tables already exist.
cat <<EOF
# Tahiti sandbox node network baseline ${VERSION}. Generated; do not edit.
table inet tahiti_sandbox_deny {}
delete table inet tahiti_sandbox_deny
table bridge tahiti_sandbox_deny {}
delete table bridge tahiti_sandbox_deny

table inet tahiti_sandbox_deny {
  comment "tahiti-network-baseline ${VERSION}"
  ${v4_set}
  ${v6_set}

  chain forward {
    type filter hook forward priority filter - 100; policy accept;
${proxy_rules}${manager_replies}${interface_rules}${manager_rules}    ip saddr @sandbox_v4 drop
    ip daddr @sandbox_v4 drop
    ip6 saddr @sandbox_v6 drop
    ip6 daddr @sandbox_v6 drop
  }

  chain input {
    type filter hook input priority filter - 100; policy accept;
${interface_rules}    ip saddr @sandbox_v4 drop
    ip6 saddr @sandbox_v6 drop
  }
}

table bridge tahiti_sandbox_deny {
  comment "tahiti-network-baseline ${VERSION}"
  ${v4_set}
  ${v6_set}

  chain forward {
    type filter hook forward priority filter - 100; policy accept;
${bridge_interface_rules}    ip saddr @sandbox_v4 drop
    ip daddr @sandbox_v4 drop
    ip6 saddr @sandbox_v6 drop
    ip6 daddr @sandbox_v6 drop
  }
}
EOF
