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

if [[ $# -ne 1 ]]; then
  printf 'usage: %s unsafe|dependency\n' "$0" >&2
  exit 2
fi

case "$1" in
  unsafe)
    cp "${ROOT_DIR}/Cargo.toml" "${ROOT_DIR}/Cargo.lock" \
      "${ROOT_DIR}/rust-toolchain.toml" "${FIXTURE_DIR}/"
    cp -R "${ROOT_DIR}/crates" "${FIXTURE_DIR}/"
    mkdir -p "${FIXTURE_DIR}/protocol"
    cp -R "${ROOT_DIR}/protocol/fixtures" "${FIXTURE_DIR}/protocol/"
    if ! CARGO_TERM_COLOR=never "${ROOT_DIR}/scripts/check-unsafe.sh" \
      "${FIXTURE_DIR}/Cargo.toml" >"${FIXTURE_DIR}/unsafe-baseline.log" 2>&1; then
      printf 'unsafe-code gate rejected the valid baseline fixture\n' >&2
      exit 1
    fi
    cat >"${FIXTURE_DIR}/crates/tahiti/src/main.rs" <<'EOF'
fn main() {
    let _observed = unsafe { std::ptr::read_volatile(&0_u8) };
}
EOF

    if CARGO_TERM_COLOR=never "${ROOT_DIR}/scripts/check-unsafe.sh" \
      "${FIXTURE_DIR}/Cargo.toml" \
      >"${FIXTURE_DIR}/unsafe.log" 2>&1; then
      printf 'unsafe-code gate accepted an unsafe fixture\n' >&2
      exit 1
    fi
    printf 'unsafe-code negative gate passed\n'
    ;;
  dependency)
    if CARGO_TERM_COLOR=never cargo deny --manifest-path \
      "${ROOT_DIR}/tests/fixtures/vulnerable/Cargo.toml" \
      --config "${ROOT_DIR}/deny.toml" --offline --locked \
      check advisories >"${FIXTURE_DIR}/dependency.log" 2>&1; then
      printf 'dependency gate accepted a vulnerable fixture\n' >&2
      exit 1
    fi
    if ! grep -Fq 'RUSTSEC-2020-0071' "${FIXTURE_DIR}/dependency.log" ||
      ! grep -Fq 'time 0.1.44' "${FIXTURE_DIR}/dependency.log"; then
      printf 'dependency fixture failed for an unexpected reason\n' >&2
      exit 1
    fi
    printf 'vulnerable-dependency negative gate passed\n'
    ;;
  *)
    printf 'unknown security gate: %s\n' "$1" >&2
    exit 2
    ;;
esac

