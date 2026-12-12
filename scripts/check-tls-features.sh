#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'TLS feature check failed: %s\n' "$1" >&2
  exit 1
}

# Tahiti's own TLS-handling crates that do not depend on kube-client must never
# pull in rustls/tls12 through Cargo feature unification. (kube-client 5.3.0
# transitively enables hyper-rustls/tls12 in the `tahiti` binary; runtime TLS
# 1.2 rejection tests and tahiti-tls's explicit TLS 1.3 + cipher-suite filters
# protect every endpoint in that binary.)
for pkg in tahiti-tls tahiti-guest-channel tahiti-egress; do
  tree_output="$(cargo tree --manifest-path "${ROOT_DIR}/Cargo.toml" --locked --offline -p "${pkg}" -e features -i rustls)"
  if grep -Fq 'rustls feature "tls12"' <<<"${tree_output}"; then
    printf '%s\n' "${tree_output}" >&2
    fail "${pkg} enables rustls/tls12 via feature unification"
  fi
done

printf 'TLS feature check passed (no rustls/tls12 in tahiti-tls, tahiti-guest-channel, tahiti-egress)\n'
