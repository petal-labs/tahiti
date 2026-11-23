# Phase 3 exit gate

Phase 3 is complete only when the gate below passes. It proves deny-by-default
mediation at the packet layer and the application layer separately, then
proves both together end to end: a guest behind the shipped node ruleset
reaches authorized HTTPS only through the real egress proxy.

## Reproduction

Run on Linux, as root or with passwordless sudo, with nftables, iproute2, and
python3:

```sh
./tests/phase3_exit_gate_contract.sh
./scripts/verify-phase3-gate.sh
```

The dedicated `Phase 3 exit gate` CI job runs the same commands. The script
runs each selected test with `--exact` and fails unless it reports exactly one
passing test. It then runs the packet-layer fixture
(`tests/network_baseline_fixture.sh`) and the end-to-end fixture
(`tests/phase3_gate_fixture.sh`).

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Node-enforced deny-all baseline | [#20](https://github.com/petal-labs/tahiti/issues/20) | [PR #82](https://github.com/petal-labs/tahiti/pull/82) |
| Authenticated, lease-bound proxy identity | [#21](https://github.com/petal-labs/tahiti/issues/21) | [PR #83](https://github.com/petal-labs/tahiti/pull/83) |
| Proxy-side DNS and IP controls | [#22](https://github.com/petal-labs/tahiti/issues/22) | [PR #84](https://github.com/petal-labs/tahiti/pull/84) |
| Redirect and protocol revalidation | [#23](https://github.com/petal-labs/tahiti/issues/23) | [PR #85](https://github.com/petal-labs/tahiti/pull/85) |
| Egress accounting and quotas | [#24](https://github.com/petal-labs/tahiti/issues/24) | [PR #86](https://github.com/petal-labs/tahiti/pull/86) |

## End to end

`tests/phase3_gate_fixture.sh` wires a guest network namespace like a CNI pod
and an off-node proxy namespace. The proxy namespace also hosts HTTPS
upstreams on public-looking IPv4 and IPv6 addresses, which the host routes to
it.

In the proxy namespace, `phase3_gate serve` (`crates/tahiti-egress/examples`)
runs the real components on the system clock:

- a manager lease with an egress grant;
- the egress proxy, `ResolvingPolicy`, and request quotas;
- a file audit sink.

It writes the guest's owner-only bundle. In the guest namespace,
`phase3_gate check` runs with nothing but that bundle and reports:

| Check | Proves |
| --- | --- |
| `authorized` | HTTPS to an allowlisted name succeeds through the proxy, with the guest trusting only its interception authority |
| `authorized_ipv6` | The same for a name that resolves to IPv6 |
| `direct_ipv4`, `direct_ipv6` | The same upstream addresses are unreachable directly: the packet layer drops them |
| `unauthorized_destination` | A name outside the allowlist is denied |
| `ip_literal` | `CONNECT` to the upstream's IP address is denied |
| `rebinding` | A name whose answer mixes public and loopback addresses is denied |
| `private_resolution` | An allowlisted name that resolves to a private address is denied |
| `redirect_public` | An approved HTTPS redirect reaches the guest |
| `redirect_private` | A redirect to a private target is replaced by a bare 403 |
| `upgrade` | A WebSocket upgrade is refused |
| `quota` | The request budget ends in a 429 |

The fixture also proves its own sensitivity:

- **Control:** without the ruleset, the direct path is open, and the gate
  must fail on `direct_ipv4`.
- **Packet layer:** with the ruleset loaded, `tahiti-egress-probe --defaults`
  confirms that no direct, alternate-DNS, IPv6, or metadata path exists
  beside the proxy.
- **Audit:** the audit log must contain every decision class: `Allowed`,
  `DeniedByPolicy`, `DeniedIpLiteral`, `DeniedUnsafeAddress`,
  `RedirectAllowed`, `RedirectDenied`, `ProtocolDenied`, `QuotaExceeded`,
  `RequestStarted`, and `RequestCompleted`. It must contain no query
  secret, bearer token, or response content.
- **Fault:** with a failing audit sink, authorized HTTPS must fail.

## Exact gate tests

| Gate failure condition | Gate tests |
| --- | --- |
| Unauthorized destination | `names_outside_the_allowlist_are_never_resolved`, `unsafe_and_literal_destinations_are_blocked_before_connecting`, `missing_unscoped_and_foreign_identities_are_rejected`, `cross_workspace_and_stale_leases_are_rejected`, `identity_expiry_and_rotation_are_enforced`, `forged_identity_headers_are_ignored`, `guest_rejects_its_own_egress_certificate_as_a_manager` |
| Direct path | `tests/network_baseline_fixture.sh` (every class and the proxy-only exception), the end-to-end `direct_ipv4` and `direct_ipv6` checks, `sandbox_pods_schedule_only_on_nodes_attested_for_the_network_baseline`, `weakened_or_missing_isolation_blocks_create_and_ready` |
| SSRF and rebinding bypass | `dns_rebinding_cannot_turn_an_allowed_name_internal`, `any_unsafe_address_in_an_answer_denies_the_request`, `numeric_and_obfuscated_names_never_parse`, `only_global_unicast_is_public`, `unsafe_redirects_are_replaced_and_never_reach_the_guest`, `unsafe_locations_are_classified`, `nested_connect_upgrades_and_foreign_hosts_are_refused`, `non_tls_and_non_http_inside_the_tunnel_are_refused`, `the_upstream_certificate_is_verified_for_the_destination` |
| Quota bypass | `parallel_streams_and_retries_cannot_exceed_the_caps`, `the_request_cap_returns_a_stable_429_until_the_window_resets`, `the_byte_cap_truncates_exactly_and_closes_the_tunnel` |
| Missing audit | `unrecorded_requests_are_never_forwarded`, `audit_failure_on_a_redirect_fails_closed`, `request_records_correlate_without_secrets`, and the fixture's fault stage |

The gate also runs the acceptance tests of each dependency:

- `valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded`
- `allowed_public_hostnames_tunnel_to_exactly_the_pinned_address`
- `approved_https_redirects_between_approved_destinations_pass`
- `resolution_failures_fail_closed`
- `egress_credentials_exist_only_when_granted`

## Outstanding live evidence

The fixtures run the shipped ruleset and the real proxy in Linux network
namespaces, not on a Kubernetes node with a CNI and Kata. The live
counterparts are the opt-in `live_egress` test (#20), guest live conformance
(`live_guest.rs`, #79), which found every in-guest egress attempt denied, and
live guest egress (`live_egress.rs` in `tahiti-client`, #177). The guest
forwarder, the interception authority beside the bundle, the proxy in the
service, and grant registration are ADR-059. On AKS with Kata, curl in the
guest reached only its identity's allowed destination through them, and
every other path, the lease's identity replayed after release included, was
refused (`runtime/evidence/azure-2026-11-23-guest-egress.json`).
