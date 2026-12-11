#!/usr/bin/env bash
# Phase 3 exit gate. Requires Linux, nftables, iproute2, python3, and root or
# passwordless sudo for the two network-namespace fixtures (see
# docs/phase3-exit-gate.md).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
cd "${ROOT_DIR}"

fail() {
  printf 'Phase 3 exit gate failed: %s\n' "$1" >&2
  exit 1
}

[[ "$(uname -s)" == Linux ]] || fail 'the gate must run on Linux'
if [[ "$(id -u)" == 0 ]]; then
  as_root=()
else
  as_root=(sudo -n)
fi

# The guest-channel unit tests start the tahiti-guest binary as their shim.
cargo build --quiet -p tahiti-guest-channel --bins
cargo build --quiet -p tahiti-egress --bin tahiti-egress-probe
cargo build --quiet -p tahiti-egress --example phase3_gate
target_dir="$(cargo metadata --format-version 1 --no-deps |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"

# Runs one exact test and fails unless it ran and passed.
run_exact() {
  local package="$1" target="$2" name="$3" output
  # shellcheck disable=SC2086 # target is "--lib" or "--test <name>"
  if ! output="$(cargo test --quiet -p "${package}" ${target} "${name}" -- --exact 2>&1)"; then
    printf '%s\n' "${output}" >&2
    fail "${name} failed"
  fi
  grep -Fq 'test result: ok. 1 passed' <<<"${output}" || fail "${name} did not run"
}

egress() { run_exact tahiti-egress "--test $1" "$2"; }
egress_unit() { run_exact tahiti-egress --lib "$1"; }

# Identity: only a scoped guest with a live lease reaches the proxy.
egress egress_proxy valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded
egress egress_proxy missing_unscoped_and_foreign_identities_are_rejected
egress egress_proxy cross_workspace_and_stale_leases_are_rejected
egress egress_proxy identity_expiry_and_rotation_are_enforced
egress egress_proxy forged_identity_headers_are_ignored
run_exact tahiti-guest-channel --lib tests::guest_rejects_its_own_egress_certificate_as_a_manager
run_exact tahiti-guest-channel "--test guest_egress_credentials" egress_credentials_exist_only_when_granted

# DNS and IP: resolved on the proxy, unsafe and literal destinations blocked.
egress dns_policy dns_rebinding_cannot_turn_an_allowed_name_internal
egress dns_policy any_unsafe_address_in_an_answer_denies_the_request
egress dns_policy numeric_and_obfuscated_names_never_parse
egress dns_policy names_outside_the_allowlist_are_never_resolved
egress dns_policy resolution_failures_fail_closed
egress egress_proxy unsafe_and_literal_destinations_are_blocked_before_connecting
egress egress_proxy allowed_public_hostnames_tunnel_to_exactly_the_pinned_address
egress_unit address::tests::only_global_unicast_is_public

# Redirects and protocols: no opaque tunnel, every redirect revalidated.
egress egress_http approved_https_redirects_between_approved_destinations_pass
egress egress_http unsafe_redirects_are_replaced_and_never_reach_the_guest
egress egress_http nested_connect_upgrades_and_foreign_hosts_are_refused
egress egress_http non_tls_and_non_http_inside_the_tunnel_are_refused
egress egress_http the_upstream_certificate_is_verified_for_the_destination
egress egress_http audit_failure_on_a_redirect_fails_closed
egress_unit redirect::tests::unsafe_locations_are_classified

# Quotas and audit.
egress egress_quota parallel_streams_and_retries_cannot_exceed_the_caps
egress egress_quota the_request_cap_returns_a_stable_429_until_the_window_resets
egress egress_quota the_byte_cap_truncates_exactly_and_closes_the_tunnel
egress egress_quota request_records_correlate_without_secrets
egress egress_quota unrecorded_requests_are_never_forwarded

# Placement: sandboxes run only on baseline-attested, isolated nodes.
run_exact tahiti-driver-k8s --lib tests::sandbox_pods_schedule_only_on_nodes_attested_for_the_network_baseline
run_exact tahiti-driver-k8s --lib tests::weakened_or_missing_isolation_blocks_create_and_ready

# Packet layer, then both layers end to end.
"${as_root[@]}" tests/network_baseline_fixture.sh "${target_dir}/debug/tahiti-egress-probe" >/dev/null ||
  fail 'network baseline fixture failed'
"${as_root[@]}" tests/phase3_gate_fixture.sh "${target_dir}/debug/examples/phase3_gate" \
  "${target_dir}/debug/tahiti-egress-probe" || fail 'end-to-end gate fixture failed'

printf 'Phase 3 exit gate passed\n'
