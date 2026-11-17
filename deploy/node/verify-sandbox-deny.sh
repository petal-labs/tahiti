#!/usr/bin/env bash
# Verifies that the loaded Tahiti deny-all ruleset (ADR-018) is exactly the
# pinned ruleset file.
#
#   verify-sandbox-deny.sh            exit 0 only if the live tables match
#   verify-sandbox-deny.sh --repair   reload the file first if they do not,
#                                     then verify again
#
# The file is $TAHITI_RULESET (default /etc/tahiti/sandbox-deny.nft). The
# expected tables are produced by loading the file into a throwaway network
# namespace, so the comparison uses nft's own canonical listing: any removed,
# added, or altered rule, set element, hook, or priority fails verification.
set -euo pipefail

RULESET="${TAHITI_RULESET:-/etc/tahiti/sandbox-deny.nft}"
readonly RULESET

fail() {
  printf 'verify-sandbox-deny: %s\n' "$1" >&2
  exit 1
}

listing() {
  nft list table inet tahiti_sandbox_deny && nft list table bridge tahiti_sandbox_deny
}

verify() {
  local expected live
  [[ -r "${RULESET}" ]] || fail 'pinned ruleset file is missing'
  # shellcheck disable=SC2016
  expected="$(unshare --net bash -c "$(declare -f listing)"'
    nft -f "$1" && listing' _ "${RULESET}")" || fail 'pinned ruleset does not load'
  live="$(listing 2>/dev/null)" || return 1
  [[ "${live}" == "${expected}" ]]
}

case "${1:-}" in
  '') verify || fail 'live ruleset is missing or differs from the pinned file' ;;
  --repair)
    verify && exit 0
    nft -f "${RULESET}"
    verify || fail 'ruleset still differs after reload'
    ;;
  *)
    printf 'verify-sandbox-deny: unknown argument\n' >&2
    exit 2
    ;;
esac
