# Phase 6 exit gate

Phase 6 is complete only when the gate below passes against real Chromium. It
proves that an agent can use an authenticated browser session through the
broker without ever seeing a cookie, credential, or CDP channel, that a human
operator can take over and hand back safely, that downloads leave only as
scanned immutable artifacts, and that each workspace has an independent
profile. It also measures what the broker costs.

## Reproduction

Run from the repository root:

```sh
./tests/phase6_exit_gate_contract.sh
TAHITI_CHROMIUM=<absolute chromium binary> ./scripts/verify-phase6-gate.sh
```

The dedicated `Phase 6 exit gate` CI job runs the same commands with
`/opt/google/chrome/chrome`.
- **Real Chromium is required.** The verifier refuses to start without an
  executable `TAHITI_CHROMIUM`, and it exports `TAHITI_REQUIRE_CHROMIUM=1`, so
  a missing browser fails the live tests instead of skipping them.
- **Every selected test must run.** Each test runs with `--exact`, and the
  verifier fails unless exactly one test ran and passed. A renamed or
  filtered-out security test cannot silently weaken the gate.
- **Benchmark size.** Set `TAHITI_BENCH_RUNS` (3 to 200, default 10) for more
  benchmark samples.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Isolated browser broker skeleton | [#37](https://github.com/petal-labs/tahiti/issues/37) | [PR #99](https://github.com/petal-labs/tahiti/pull/99) |
| Redacted accessibility snapshots | [#38](https://github.com/petal-labs/tahiti/issues/38) | [PR #100](https://github.com/petal-labs/tahiti/pull/100) |
| Policy-guarded browser actions | [#39](https://github.com/petal-labs/tahiti/issues/39) | [PR #101](https://github.com/petal-labs/tahiti/pull/101) |
| Browser secret autofill | [#40](https://github.com/petal-labs/tahiti/issues/40) | [PR #102](https://github.com/petal-labs/tahiti/pull/102) |
| Exclusive user/agent takeover | [#41](https://github.com/petal-labs/tahiti/issues/41) | [PR #103](https://github.com/petal-labs/tahiti/pull/103) |
| Quarantined browser downloads | [#42](https://github.com/petal-labs/tahiti/issues/42) | [PR #104](https://github.com/petal-labs/tahiti/pull/104), [PR #105](https://github.com/petal-labs/tahiti/pull/105) |

## End-to-end evidence

`real_chromium_authenticated_session_exposes_no_cookie_or_cdp_and_hands_over_safely`
drives one real Chromium session through the lease-bound egress proxy:

1. **Sign in.** The agent signs in with a broker-held credential through
   single-use autofill grants (ADR-035). The site sets a session cookie.
2. **Typed actions.** The agent types and selects on the authenticated session
   (ADR-034).
3. **Takeover.** An operator takes control and gets a fresh snapshot. The
   agent's click is refused with `control_held_by_user`. The operator submits
   the form and releases control. After release:
   - the released control lease is `control_invalid`;
   - the agent's earlier element ID is `element_expired`;
   - the agent re-observes the page the operator left (ADR-036).
4. **Downloads.** The agent downloads a clean report and an EICAR fixture.
   Only the report is published, as a checksum-addressed artifact whose bytes
   match. The fixture stays quarantined as `malware` (ADR-037).
5. **No raw access.** Raw CDP, `javascript:` navigation, script fields, and
   cookie reads are refused before they reach the browser.
6. **No egress bypass.** Unlisted and private destinations are denied, the
   egress proxy records the refusal, and the site saw no other host.
7. **Nothing leaks.** No password, encoded credential, session ID,
   `sid=`/`Set-Cookie` text, DevTools or `ws://` endpoint, or broker path
   appears in any response, snapshot, error, or audit record. No profile
   publishes a `DevToolsActivePort`.

## Profile isolation evidence

`real_chromium_workspace_profiles_are_independent` runs two workspaces of the
same tenant on one broker at the same time:
- **Separate sessions.** The agent's workspace signs in. The peer opens the
  same site and is `Not signed in`.
- **No cross-addressing.** Neither workspace can address the other's session
  (`not_found`).
- **Retention across restarts.** After restarts, the agent is still signed in
  and the peer still is not.
- **Separate private profiles.** There are exactly two `0700` profiles, and
  only the agent's cookie store holds a cookie for the site.

`unencrypted_abandoned_or_relabelled_profiles_never_launch` proves the store
side of the boundary:
- a profile without its own key reference never launches;
- a profile relabelled to another workspace never launches;
- an abandoned profile never launches.

## Negative and fault evidence

| Gate failure condition | Exact gate tests |
| --- | --- |
| Cookie, token, or credential exposure | `real_chromium_authenticated_session_exposes_no_cookie_or_cdp_and_hands_over_safely`, `passwords_tokens_cookies_hidden_fields_and_urls_never_appear`, `real_chromium_signs_in_with_a_broker_held_secret_that_never_surfaces`, `real_chromium_never_types_a_secret_where_focus_was_moved`, `lease_revocation_credential_and_audit_failures_fail_closed` |
| Raw CDP or JavaScript access | `launch_exposes_no_cdp_port_inherited_environment_or_shared_profile`, `typed_api_rejects_cdp_identity_paths_unknown_fields_and_oversized_input`, `real_chromium_process_has_no_listening_socket_inherited_env_or_survivors`, `action_schema_rejects_unsafe_urls_scripts_raw_cdp_and_oversized_input` |
| Egress bypass | `egress_routes_follow_the_lease_on_every_action`, `egress_audit_browser_and_cancellation_failures_fail_closed`, `real_chromium_denies_cross_origin_private_disallowed_and_popup_escapes` |
| Stale control | `agent_commands_racing_a_takeover_never_run_under_user_control`, `stale_wrong_role_foreign_and_unleased_element_actions_are_denied`, `an_unrenewed_control_lease_expires_back_to_the_agent`, `a_takeover_between_approval_and_fill_cancels_the_fill` |
| Unsafe download publication | `malware_stays_quarantined_and_is_never_published`, `oversized_unapproved_and_interrupted_downloads_are_blocked_without_residue`, `a_symlinked_download_is_refused_by_the_descriptor_relative_publisher`, `real_chromium_blocks_downloads_from_unapproved_origins`, `real_chromium_cancels_oversized_downloads_while_the_broker_is_idle` |
| Shared or unencrypted profile | `real_chromium_workspace_profiles_are_independent`, `unencrypted_abandoned_or_relabelled_profiles_never_launch` |

The gate was mutation-checked: with the product protections deliberately
broken, the gate fails.
- **Agent acting under user control.** Letting the agent act while a user
  holds control fails the end-to-end test ("the agent is paused while the
  operator holds control").
- **Download from any origin.** Allowing downloads from any origin fails
  `real_chromium_blocks_downloads_from_unapproved_origins`: the file was
  published.

## Measured overhead

`real_chromium_browser_overhead_is_measured_and_bounded` prints one
`phase6-overhead` line per metric, and the CI job log keeps them for every
run. It measures the following, from the DG-03 plan in ADR-032:

| Metric | Method |
| --- | --- |
| `bare_launch` | bare `ChromiumLauncher` to `about:blank` on a fresh profile, no broker; the comparison point |
| `cold_start` | broker `start_blank_page` for a workspace whose profile does not exist yet |
| `broker_cold_overhead` | `cold_start` p50 minus `bare_launch` p50: profile claim, preference enforcement, egress and popup containment setup |
| `warm_start` | broker `start_blank_page` on a profile retained from earlier sessions |
| `idle_rss` | summed RSS of the browser's process group on `about:blank`, after 2 s idle; an upper bound |
| `idle_pss` | summed proportional set size (`Pss` in `/proc/<pid>/smaps_rollup`) of the same processes; Linux only |
| `profile_growth` | profile bytes after the first session and after `runs + 1` sessions |
| `navigate`, `snapshot`, `action` | typed navigation, redacted snapshot, and `type_text` latency on an authenticated session |
| `login_retention` | sign in once, then stop, start, and check the account page `runs` times |

Recorded results, with `TAHITI_BENCH_RUNS=10` and the local directory profile
store:

| Metric | macOS 15 (Apple M1 Pro), Chrome 157 | Linux (Debian bookworm container, non-root), Chromium 156 | CI (`ubuntu-24.04` runner), Chrome 157 |
| --- | --- | --- | --- |
| `bare_launch` p50 / p95 | 342 / 348 ms | 119 / 123 ms | 280 / 681 ms |
| `cold_start` p50 / p95 | 350 / 370 ms | 130 / 176 ms | 312 / 317 ms |
| `broker_cold_overhead` p50 | 8 ms | 11 ms | 31 ms |
| `warm_start` p50 / p95 | 350 / 357 ms | 126 / 130 ms | 266 / 665 ms |
| `idle_rss` | 757 MiB | 935 MiB | 1185 MiB |
| `idle_pss` | not available | 385 MiB | 342 MiB |
| `profile_growth` | 3.1 MiB after 1, 8.4 MiB after 11 sessions | 2.5 MiB after 1, 2.6 MiB after 11 sessions | 2.6 MiB after 1, 2.9 MiB after 11 sessions |
| `navigate` p50 / p95 | 29 / 41 ms | 36 / 44 ms | 34 / 38 ms |
| `snapshot` p50 / p95 | 5 / 11 ms | 6 / 8 ms | 6 / 8 ms |
| `action` p50 / p95 | 426 / 467 ms | 429 / 468 ms | 410 / 411 ms |
| `login_retention` | 10 of 10 | 10 of 10 | 10 of 10 |

How to read these numbers:
- **The broker adds little to startup.** It adds about 10 to 30 ms to a cold
  start over bare Chromium; nearly all start time is the browser itself.
  Shared CI runners show occasional slow launches in the p95.
- **Action latency is the settle window.** It is dominated by the broker's
  bounded wait for a navigation an action may trigger (ADR-034), not by
  input dispatch.
- **Proportional memory is the real cost.** Summed RSS counts a page shared
  between Chromium processes once per process, so it overstates real use.
  PSS splits each shared page between the processes that map it, so the
  group's PSS is what one more browser actually costs. Linux must report it;
  macOS has no `/proc`, so only the RSS upper bound is available there.
- **Login retention is exact.** It must be 100%; anything less is a
  correctness failure, not a tuning issue.

The test enforces loose ceilings that catch gross regressions:
- bare, cold, and warm start p95 under 15 s;
- snapshot p50 under 2 s;
- action p50 under 5 s;
- idle memory under 1.5 GiB: PSS on Linux, where the gate fails if PSS
  cannot be read, and summed RSS elsewhere;
- a profile under 256 MiB;
- every restart keeps the login.

### Not yet measured

ADR-032 also asks to compare the encrypted profile volume against an
ephemeral tmpfs profile on the production runtime (Kata, ADR-005) and storage
class, and to measure volume attach time. Neither that runtime nor that
storage class is available to this gate, which measures the local directory
profile store on the CI runner and a developer machine. Those comparisons
must be recorded with the runtime, storage class, Chromium version, and
commit when the production runtime is available. Until then, the numbers
above are the evidence that the broker itself adds no material overhead.
