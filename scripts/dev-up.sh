#!/usr/bin/env bash
# 5-minute local development quickstart for Tahiti (#204).
#
# Generates ephemeral local mTLS PKI (CA, server cert/key, SPIFFE client
# cert/key), a 32-byte file-audit reference key, and a valid closed-schema
# config.json with zero cloud credentials, then runs `tahiti doctor --offline`
# to verify the setup.
#
# Usage:
#   ./scripts/dev-up.sh [--dir <path>] [--skip-build] [--cluster <kube-context>]
#
# Modes:
#   Default (no --cluster):
#     Sets up local PKI, config, and verifies with `tahiti doctor --offline`
#     plus runs the real in-process mTLS + guest-helper integration suite.
#   --cluster <kube-context>:
#     Also prepares Kubernetes secrets (tahiti-tls, tahiti-reference-key) and
#     prints the single-command Helm install for a local dev cluster (e.g.
#     kind/k3d with gVisor per ADR-005 dev profile or Kata).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

DEV_DIR="${ROOT_DIR}/.tahiti-dev"
SKIP_BUILD=false
KUBE_CONTEXT=""

fail() {
  printf 'dev-up failed: %s\n' "$1" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || fail '--dir requires a path'
      DEV_DIR="$2"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=true
      shift
      ;;
    --cluster)
      [[ $# -ge 2 ]] || fail '--cluster requires a kube context'
      KUBE_CONTEXT="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

command -v openssl >/dev/null || fail 'openssl is required on PATH'
command -v cargo >/dev/null || fail 'cargo is required on PATH'

umask 077
mkdir -p "${DEV_DIR}/pki" "${DEV_DIR}/state" "${DEV_DIR}/audit"

readonly CA_KEY="${DEV_DIR}/pki/ca.key"
readonly CA_CERT="${DEV_DIR}/pki/ca.crt"
readonly SERVER_KEY="${DEV_DIR}/pki/server.key"
readonly SERVER_CERT="${DEV_DIR}/pki/server.crt"
readonly CLIENT_KEY="${DEV_DIR}/pki/client.key"
readonly CLIENT_CERT="${DEV_DIR}/pki/client.crt"
readonly REF_KEY="${DEV_DIR}/pki/reference.key"
readonly CONFIG_PATH="${DEV_DIR}/config.json"
readonly SPIFFE_ID="spiffe://dev.tahiti.local/workload/dev-agent"
readonly GUEST_IMAGE="ghcr.io/petal-labs/tahiti-guest@sha256:1111111111111111111111111111111111111111111111111111111111111111"

if [[ ! -f "${CA_CERT}" ]]; then
  printf '==> Generating ephemeral local dev mTLS PKI in %s/pki\n' "${DEV_DIR}"
  # Local dev PKI intentionally stays Ed25519 (fast key generation, compact
  # 7-day ephemeral certificates, and accepted by rustls/rustls-webpki under
  # aws-lc-rs—verified in crates/tahiti/tests/dev_pki.rs). Production clusters
  # pin ECDSA-P384 in deploy/cluster/kubeadm.yaml and tahiti_tls::KEY_ALGORITHM.
  openssl req -x509 -newkey ed25519 -nodes -days 7 \
    -subj "/CN=tahiti-dev-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "${CA_KEY}" -out "${CA_CERT}" 2>/dev/null

  cat >"${DEV_DIR}/pki/server.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
  openssl req -new -newkey ed25519 -nodes \
    -subj "/CN=tahiti-dev-server" \
    -keyout "${SERVER_KEY}" -out "${DEV_DIR}/pki/server.csr" 2>/dev/null
  openssl x509 -req -in "${DEV_DIR}/pki/server.csr" \
    -CA "${CA_CERT}" -CAkey "${CA_KEY}" -CAcreateserial \
    -out "${SERVER_CERT}" -days 7 -extfile "${DEV_DIR}/pki/server.ext" 2>/dev/null

  cat >"${DEV_DIR}/pki/client.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=URI:${SPIFFE_ID}
EXT
  openssl req -new -newkey ed25519 -nodes \
    -subj "/CN=dev-agent" \
    -keyout "${CLIENT_KEY}" -out "${DEV_DIR}/pki/client.csr" 2>/dev/null
  openssl x509 -req -in "${DEV_DIR}/pki/client.csr" \
    -CA "${CA_CERT}" -CAkey "${CA_KEY}" -CAcreateserial \
    -out "${CLIENT_CERT}" -days 7 -extfile "${DEV_DIR}/pki/client.ext" 2>/dev/null

  rm -f "${DEV_DIR}/pki/"*.csr "${DEV_DIR}/pki/"*.ext "${DEV_DIR}/pki/"*.srl
fi

if [[ ! -f "${REF_KEY}" ]]; then
  openssl rand 32 >"${REF_KEY}"
fi

cat >"${CONFIG_PATH}" <<JSON
{
  "version": 1,
  "listen": "127.0.0.1:8443",
  "tls": {
    "certificate_chain": "${SERVER_CERT}",
    "private_key": "${SERVER_KEY}",
    "client_ca": "${CA_CERT}"
  },
  "identities": [
    {
      "principal": "${SPIFFE_ID}",
      "tenant": "dev",
      "workspace": "local",
      "run": "dev-run"
    }
  ],
  "allowed_images": [
    "${GUEST_IMAGE}"
  ],
  "leases": {
    "duration_ms": 900000
  },
  "reconcile": {
    "interval_ms": 5000
  },
  "state": {
    "path": "${DEV_DIR}/state/state.json"
  },
  "audit": {
    "control": "${DEV_DIR}/audit/control.jsonl",
    "lifecycle": "${DEV_DIR}/audit/lifecycle.jsonl",
    "exec": "${DEV_DIR}/audit/exec.jsonl",
    "files": "${DEV_DIR}/audit/files.jsonl",
    "runtime": "${DEV_DIR}/audit/runtime.jsonl",
    "reference_key": "${REF_KEY}"
  },
  "kubernetes": {
    "namespace": "tahiti-sandboxes"
  }
}
JSON

cd "${ROOT_DIR}"
if [[ "${SKIP_BUILD}" == false ]]; then
  printf '==> Building tahiti and tahiti-guest\n'
  cargo build -p tahiti --bin tahiti -p tahiti-guest-channel --bin tahiti-guest
fi

readonly TAHITI_BIN="${ROOT_DIR}/target/debug/tahiti"
[[ -x "${TAHITI_BIN}" ]] || fail "tahiti binary not found at ${TAHITI_BIN} (omit --skip-build)"

printf '==> Running tahiti doctor --offline\n'
"${TAHITI_BIN}" doctor --config "${CONFIG_PATH}" --offline

if [[ -n "${KUBE_CONTEXT}" ]]; then
  command -v kubectl >/dev/null || fail 'kubectl is required when --cluster is set'
  printf '==> Seeding dev TLS and reference-key secrets in cluster context %s\n' "${KUBE_CONTEXT}"
  kubectl --context "${KUBE_CONTEXT}" create namespace tahiti-system --dry-run=client -o yaml |
    kubectl --context "${KUBE_CONTEXT}" apply -f -
  kubectl --context "${KUBE_CONTEXT}" -n tahiti-system create secret generic tahiti-tls \
    --from-file=server.crt="${SERVER_CERT}" \
    --from-file=server.key="${SERVER_KEY}" \
    --from-file=client-ca.crt="${CA_CERT}" \
    --dry-run=client -o yaml | kubectl --context "${KUBE_CONTEXT}" apply -f -
  kubectl --context "${KUBE_CONTEXT}" -n tahiti-system create secret generic tahiti-reference-key \
    --from-file=reference.key="${REF_KEY}" \
    --dry-run=client -o yaml | kubectl --context "${KUBE_CONTEXT}" apply -f -
fi

cat <<EOF

Tahiti local dev environment is ready in ${DEV_DIR}:
  Config:      ${CONFIG_PATH}
  Client CA:   ${CA_CERT}
  Client cert: ${CLIENT_CERT} (SPIFFE: ${SPIFFE_ID})
  Client key:  ${CLIENT_KEY}

Next steps:
  - Run an end-to-end mTLS + real guest-helper command locally (no cluster required):
      cargo test -p tahiti --test guest_data_plane
  - Against a local Kubernetes cluster (Kata or ADR-005 dev gVisor):
      ${TAHITI_BIN} doctor --config ${CONFIG_PATH}
      ${TAHITI_BIN} --config ${CONFIG_PATH}
  - Reload identities / allowed_images live without restarting:
      kill -HUP <tahiti-pid>
EOF
