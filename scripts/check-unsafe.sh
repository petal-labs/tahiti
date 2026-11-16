#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

if (( $# > 1 )); then
  printf 'usage: %s [path/to/Cargo.toml]\n' "$0" >&2
  exit 2
fi

manifest_path="${1:-${ROOT_DIR}/Cargo.toml}"
case "${manifest_path}" in
  Cargo.toml | */Cargo.toml) ;;
  *)
    printf 'manifest path must end with Cargo.toml: %s\n' "${manifest_path}" >&2
    exit 2
    ;;
esac

if [[ ! -f "${manifest_path}" ]]; then
  printf 'manifest does not exist: %s\n' "${manifest_path}" >&2
  exit 2
fi

cargo clippy --manifest-path "${manifest_path}" --workspace --all-targets \
  --all-features --no-deps -- -Funsafe-code

