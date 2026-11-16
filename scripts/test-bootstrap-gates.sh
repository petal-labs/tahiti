#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
FIXTURE_DIR="$(mktemp -d)"
readonly FIXTURE_DIR

cleanup() {
  rm -rf -- "${FIXTURE_DIR}"
}
trap cleanup EXIT

cp "${ROOT_DIR}/Cargo.toml" "${ROOT_DIR}/Cargo.lock" \
  "${ROOT_DIR}/rust-toolchain.toml" "${FIXTURE_DIR}/"
cp -R "${ROOT_DIR}/crates" "${FIXTURE_DIR}/"
mkdir -p "${FIXTURE_DIR}/protocol"
cp -R "${ROOT_DIR}/protocol/fixtures" "${FIXTURE_DIR}/protocol/"

printf 'fn main(){println!("format gate fixture");}\n' \
  >"${FIXTURE_DIR}/crates/tahiti/src/main.rs"

if cargo fmt --manifest-path "${FIXTURE_DIR}/Cargo.toml" --all --check \
  >/dev/null 2>&1; then
  printf 'format gate accepted an unformatted fixture\n' >&2
  exit 1
fi

cat >"${FIXTURE_DIR}/crates/tahiti/src/main.rs" <<'EOF'
fn main() {
    let values: Vec<u8> = Vec::new();
    if values.len() == 0 {
        println!("lint gate fixture");
    }
}
EOF

if cargo clippy --manifest-path "${FIXTURE_DIR}/Cargo.toml" \
  --workspace --all-targets --all-features -- -D warnings >/dev/null 2>&1; then
  printf 'lint gate accepted a Clippy violation\n' >&2
  exit 1
fi

printf 'format and lint negative gates passed\n'

