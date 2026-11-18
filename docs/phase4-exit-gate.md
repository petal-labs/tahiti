# Phase 4 exit gate

Phase 4 is complete only when the deterministic gate below passes. It proves
that an authenticated, live-lease caller can perform one exactly authorized and
approved connector action while OAuth credentials and manager-owned audit
evidence remain outside the guest boundary. Security-negative and fault tests
make the gate fail on token exposure, cross-scope use, approval replay, stale
leases, revocation bypass, or fail-open dependency behavior.

## Reproduction

Run from the repository root:

```sh
./tests/phase4_exit_gate_contract.sh
./scripts/verify-phase4-gate.sh
```

The dedicated `Phase 4 exit gate` CI job runs the same commands. The verifier
runs every selected test with `--exact` and fails unless exactly one test ran
and passed, preventing renamed or filtered-out security tests from silently
weakening the gate.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Opaque, tenant-scoped credential references | [#26](https://github.com/petal-labs/tahiti/issues/26) | [PR #88](https://github.com/petal-labs/tahiti/pull/88) |
| Exact broker action authorization | [#27](https://github.com/petal-labs/tahiti/issues/27) | [PR #89](https://github.com/petal-labs/tahiti/pull/89) |
| Broker-internal short-lived OAuth execution | [#28](https://github.com/petal-labs/tahiti/issues/28) | [PR #90](https://github.com/petal-labs/tahiti/pull/90) |
| Exact, single-use approval grants | [#29](https://github.com/petal-labs/tahiti/issues/29) | [PR #91](https://github.com/petal-labs/tahiti/pull/91) |
| Durable revocation and fail-closed outages | [#30](https://github.com/petal-labs/tahiti/issues/30) | [PR #92](https://github.com/petal-labs/tahiti/pull/92) |

## End-to-end evidence

`authenticated_approved_connector_action_is_brokered_end_to_end` constructs the
real Phase 4 components in one integration test:

1. A verified workload identity acquires a bounded lease.
2. The broker binds tenant, workspace, run, lease, sandbox, opaque connection,
   connector, action, resource, and destination through policy authorization.
3. A manager-owned approval ledger binds the normalized arguments and exact
   body digest, then atomically consumes a single-use grant.
4. The executor checks revocation, resolves a short-lived OAuth token inside
   the broker, rechecks revocation, and dispatches once to the exact connector.
5. The guest-visible projection contains only the allowlisted `status` and
   `issue` fields. A provider token and an audit storage key returned by the
   connector are absent.
6. Authorization, approval, and revocation evidence remains in separate audit
   sinks that are never part of the guest-visible result.

## Negative and fault evidence

| Gate failure condition | Exact gate tests |
| --- | --- |
| Token or credential exposure | `guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token`, `token_expiry_lifetime_and_refresh_failure_are_explicit_and_never_call_connector` |
| Cross-identity, stale lease, or cross-scope use | `cross_tenant_and_confused_deputy_attempts_are_denied`, `expired_identity_and_stale_lease_are_denied`, `wrong_connector_and_out_of_scope_values_are_denied` |
| Approval substitution or replay | `canonical_argument_order_matches_but_changed_arguments_body_and_destination_are_denied`, `expiry_replay_and_reopen_cannot_restore_a_consumed_use`, `concurrent_ledgers_sharing_a_store_have_exactly_one_winner` |
| Revocation bypass or cached-token reuse | `connector_revocation_denies_the_next_action_and_survives_restart`, `revoked_grant_is_denied_before_consumption_and_cannot_be_replayed`, `revocation_during_token_resolution_blocks_a_cached_token_before_dispatch` |
| Authorization or approval dependency outage | `audit_failure_fails_closed_for_allow_and_deny`, `policy_outage_is_audited_and_explicitly_safe_to_retry`, `persistence_and_audit_uncertainty_fail_closed_without_an_executable_approval` |
| Credential, connector, revocation, or audit outage | `connector_retry_and_partial_failure_outcomes_are_explicit_without_automatic_retry`, `transient_revocation_outage_does_not_consume_the_grant_and_is_safe_to_retry`, `revocation_dependency_outage_is_retry_safe_and_never_resolves_credentials`, `audit_outage_during_a_clean_check_fails_closed_before_token_resolution` |

All selected failures are redacted. Failures before connector dispatch are
explicitly retry-safe; unknown or post-dispatch outcomes are never retried
automatically. Audit uncertainty denies the action, so no unaudited privileged
side effect can be admitted by the gate.
