#!/usr/bin/env bash
# Prepares one Ubuntu 24.04 node with the pinned containerd and Kubernetes
# packages. See docs/deployment.md. Run it as a user with sudo on every node.
#
#   prepare-node.sh            system or production sandbox node
#   prepare-node.sh --gvisor   also install gVisor, on development clusters only
set -euo pipefail

readonly CONTAINERD_VERSION='2.4.2-4~ubuntu.24.04~noble'
readonly KUBERNETES_VERSION='1.34.13-1.1'
readonly CNI_VERSION='1.7.1-1.1'
readonly GVISOR_RELEASE='20261109.0'
readonly GVISOR_SHA512='1a6b8f74c37b4931ef473f67ec1f601690855bedc52ac709f2fac965c69677aa0426ef44598d8eee1aed72cfdb9df87a2a5f352cb3348880fc61a7732bc10f2a'

fail() {
  printf 'node preparation failed: %s\n' "$1" >&2
  exit 1
}

gvisor=false
case "${1:-}" in
  '') ;;
  --gvisor) gvisor=true ;;
  *) fail "usage: $0 [--gvisor]" ;;
esac
[[ $# -le 1 ]] || fail "usage: $0 [--gvisor]"
grep -q 'VERSION_ID="24.04"' /etc/os-release || fail 'Ubuntu 24.04 is required'

# Kernel modules and forwarding for the CNI, and vhost for Kata's VMs.
printf 'overlay\nbr_netfilter\nvhost_vsock\nvhost_net\n' | sudo tee /etc/modules-load.d/k8s.conf >/dev/null
sudo modprobe -a overlay br_netfilter vhost_vsock vhost_net
printf 'net.bridge.bridge-nf-call-iptables = 1\nnet.bridge.bridge-nf-call-ip6tables = 1\nnet.ipv4.ip_forward = 1\n' |
  sudo tee /etc/sysctl.d/99-k8s.conf >/dev/null
sudo sysctl --system >/dev/null

sudo apt-get update -qq
sudo apt-get install -y -qq ca-certificates curl gpg jq nftables bzip2 >/dev/null
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
echo 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable' |
  sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.34/deb/Release.key |
  sudo gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.34/deb/ /' |
  sudo tee /etc/apt/sources.list.d/kubernetes.list >/dev/null
sudo apt-get update -qq
sudo apt-get install -y -qq "containerd.io=${CONTAINERD_VERSION}" "kubelet=${KUBERNETES_VERSION}" \
  "kubeadm=${KUBERNETES_VERSION}" "kubectl=${KUBERNETES_VERSION}" "kubernetes-cni=${CNI_VERSION}" >/dev/null
sudo apt-mark hold containerd.io kubelet kubeadm kubectl kubernetes-cni >/dev/null

sudo install -d -m 0755 /etc/containerd /etc/containerd/conf.d
containerd config default | sed 's/SystemdCgroup = false/SystemdCgroup = true/' |
  sudo tee /etc/containerd/config.toml >/dev/null

if [[ "${gvisor}" == true ]]; then
  work="$(mktemp -d)"
  trap 'rm -rf "${work}"' EXIT
  curl -fsSL "https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/x86_64/gvisor.tar.bz2" \
    -o "${work}/gvisor.tar.bz2"
  printf '%s  %s\n' "${GVISOR_SHA512}" "${work}/gvisor.tar.bz2" | sha512sum -c --quiet ||
    fail 'the gVisor release does not match its pinned checksum'
  tar -C "${work}" -xjf "${work}/gvisor.tar.bz2"
  # runsc runs its sentry and helpers from gvisor-bin next to itself.
  sudo install -d -m 0755 /usr/local/bin/gvisor-bin
  sudo install -m 0755 "${work}"/gvisor-bin/* /usr/local/bin/gvisor-bin/
  sudo install -m 0755 "${work}/runsc" "${work}/containerd-shim-runsc-v1" /usr/local/bin/
  printf '\n[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runsc]\n  runtime_type = "io.containerd.runsc.v1"\n' |
    sudo tee -a /etc/containerd/config.toml >/dev/null
fi

sudo systemctl restart containerd
sudo systemctl enable --now kubelet >/dev/null 2>&1
printf 'prepared %s: %s\n' "$(hostname)" "$(containerd --version | awk '{print $3}')"
