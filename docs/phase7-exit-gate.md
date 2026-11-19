# Phase 7 exit gate

Phase 7 is complete only when the deterministic gate below passes. It runs
one PetalFlow workflow end to end:
- through the generated Tahiti client and the governed adapters;
- with a durable workspace, mediated internet and credentials, and audit;
- surviving a crash and a resume.

It also runs the security-negative and fault tests that make the gate fail
on any of the following:
- lifecycle control by the LLM;
- tenant spoofing;
- overlapping writers;
- credential leakage;
- missing audit correlation.

## Reproduction

Run from the repository root:

```sh
./tests/phase7_exit_gate_contract.sh
./scripts/verify-phase7-gate.sh
```

The dedicated `Phase 7 exit gate` CI job runs the same commands. The verifier
runs every selected test by its exact name:
- **Rust:** with `--exact`, and it fails unless exactly one test ran and
  passed.
- **Go:** with `-run '^Name$'` and the race detector, and it fails unless
  exactly that top-level test ran and passed.

A renamed or filtered-out test therefore cannot silently weaken the gate.

## Dependency evidence

| Capability | Closed issue | Merged implementation |
| --- | --- | --- |
| Generated Go and Rust protocol clients | [#44](https://github.com/petal-labs/tahiti/issues/44) | [PR #109](https://github.com/petal-labs/tahiti/pull/109) |
| Deterministic PetalFlow lifecycle nodes | [#45](https://github.com/petal-labs/tahiti/issues/45) | [PR #110](https://github.com/petal-labs/tahiti/pull/110) |
| Governed exec and file adapters | [#46](https://github.com/petal-labs/tahiti/issues/46) | [PR #111](https://github.com/petal-labs/tahiti/pull/111), with invocation-bound approvals in [PR #113](https://github.com/petal-labs/tahiti/pull/113) |
| Lease-fenced durable resume | [#47](https://github.com/petal-labs/tahiti/issues/47) | [PR #114](https://github.com/petal-labs/tahiti/pull/114) |
| Cortex namespace broker | [#48](https://github.com/petal-labs/tahiti/issues/48) | [PR #115](https://github.com/petal-labs/tahiti/pull/115) |
| Telemetry schema and trace mapping | [#49](https://github.com/petal-labs/tahiti/issues/49) | [PR #116](https://github.com/petal-labs/tahiti/pull/116) |

## End-to-end workflow

`TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry`,
in `integrations/petalflow/gate`, uses:
- PetalFlow's durable runtime and run store;
- the lifecycle Guard;
- the governed `computer` tool;
- the generated Go client, over HTTPS, against a Tahiti 1.6 server that keeps
  one active lease per sandbox.

The workflow:
1. **Worker 1 starts.** It acquires the sandbox, writes `notes.txt` through
   `computer.write_file`, and then crashes while holding its lease.
2. **Worker 2 resumes.** It has its own tracer. It advances the run's
   generation, releases worker 1's claim, and reclaims under a new lease. It
   then reads `notes.txt` through `computer.read_file`, runs an allowed
   `computer.exec`, and releases.
3. **Worker 1 wakes.** It tries to write with its old lease through the
   generated client. Tahiti refuses it as `stale_lease`. The fenced run store
   refuses its attempt to record the failure over the settled run.

The test passes only when all of these hold:
- **One writer at a time.** Exactly three data-plane calls act: worker 1's
  write, then worker 2's read and exec under a different lease. The stale
  write is the only refusal, and no second claim is ever attempted while a
  lease is active.
- **Durable workspace.** The file written before the crash survives, and the
  stale write does not modify it.
- **Cleanup.** No lease is left active. The binding is at generation 2, with
  every claim released and none still wanted. Resuming again returns
  `ErrRunAlreadySettled` and claims nothing.
- **Correlated, redacted telemetry.**
  - Every Tahiti span from both workers carries the same keyed run and
    sandbox references, in schema v1.
  - Each governed command span is a child of a PetalFlow span. The commands
    from each worker belong to that worker's own trace.
  - No span carries the run or sandbox ID, a lease, the file path or
    content, the command, or an argument digest.

## Negative and fault evidence

| Gate failure condition | Exact gate tests |
| --- | --- |
| End-to-end workflow and generated clients | `TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry`, `TestAnAgentRunExecutesAndWritesThroughPolicyAndTheClient`, `rust_client_passes_the_shared_golden_exchanges`, `TestGoClientPassesTheSharedGoldenExchanges` |
| Lifecycle control by the LLM | `TestLifecycleNodesAreNotAgentTools`, `TestModelOutputCannotReshapeTheSandbox` |
| Tenant spoofing | `tenant_identity_cannot_be_asserted_by_request`, `TestTenantSpoofingAndScopeInjectionAreRefused`, `cross_tenant_and_confused_deputy_attempts_are_denied`, `payload_supplied_namespace_identity_and_credentials_are_refused` |
| Overlapping writers and crash recovery | `TestAResumedRunGetsANewLeaseAndTheOldWorkerIsFencedOut`, `TestAnExpiredLeaseCannotActAfterAWorkerCrash`, `TestConcurrentResumesProduceOneWriter`, `TestASupersededWorkerCannotOverwriteTheResumedRunsCheckpoint`, `TestEveryGenerationWritesThroughAStoreFencedToIt`, `TestASupersededWorkerCannotClaim`, `TestAReplayedApprovalForOtherArgumentsNeverReachesTheGuest` |
| Missing cleanup | `TestEveryTerminalPathReleasesTheClaim`, `TestACrashedRunIsReleasedBySweepOrResume` |
| Namespace isolation | `an_authorized_run_reads_and_writes_only_its_namespace`, `cross_namespace_cross_tenant_and_stale_lease_access_is_rejected_at_the_broker` |
| Mediated internet and credentials, and credential leakage | `authenticated_approved_connector_action_is_brokered_end_to_end`, `guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token`, `valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded`, `cross_workspace_and_stale_leases_are_rejected`, `hop_by_hop_and_proxy_credentials_never_reach_the_upstream`, `cortex_credentials_and_internals_never_leave_the_broker`, `TestEventsMapToTheClosedV1SchemaWithKeyedReferences`, `TestFailuresAndDenialsAreObservableAndFreeTextIsDropped` |
| Missing audit correlation | `TestARunProducesOneCorrelatedTraceAcrossSandboxCommandAndPolicy`, `TestDenialsAndFailuresStayObservableWithoutGuestLogs`, `TestReferencesMatchTheSharedCrossLanguageVectors`, `references_match_the_shared_cross_language_vectors`, `telemetry_follows_the_authoritative_audit_and_never_blocks_it`, `broker_decisions_map_to_redacted_correlated_telemetry`, `memory_decisions_map_to_redacted_correlated_telemetry`, `a_published_download_correlates_with_its_artifact_and_leaks_nothing`, `artifact_references_use_the_shared_workspace_scope` |

### The gate fails when a guarantee breaks

Each condition was checked by breaking it in the code and running the whole
verifier. Every change below fails the gate:

| Broken guarantee | Gate failure |
| --- | --- |
| Lifecycle nodes registered as agent tools | `TestLifecycleNodesAreNotAgentTools` |
| A memory request accepting unknown fields such as `namespace` | `payload_supplied_namespace_identity_and_credentials_are_refused` |
| A run, or a resume, writing its checkpoint unfenced | the end-to-end workflow; `TestEveryGenerationWritesThroughAStoreFencedToIt` |
| The checkpoint fence or the acquire fence ignoring a later generation | the end-to-end workflow; `TestASupersededWorkerCannotClaim` |
| Telemetry copying the argument digest | the end-to-end workflow |
| Telemetry dropping the run reference | the end-to-end workflow |

## Finding fixed by this gate

The first run of the end-to-end workflow failed. The crashed worker woke
after the resumed run settled, and wrote its failure over the run's record in
PetalFlow's run store, which has no compare-and-swap. A later resume then
re-ran the end of the graph. It did not reach Tahiti, because no lease was
reclaimed and the `computer` tool refused with `lease_unavailable`.

The Guard now hands PetalFlow a run store fenced to each generation, as
recorded in ADR-041. The fence checks the binding and then writes, in two
steps. A run store with a write conditioned on the generation would close the
remaining window.

## Remaining limits

- **Fakes, not a server.** No Tahiti HTTP server implements protocol 1.6 yet.
  The workflow runs against a fake that enforces its published lease rules.
- **Single process.** `MemoryBindings` and `MemoryRunStore` serve only one
  process. Workers on different hosts need durable stores with the same
  guarantees.
- **Rust telemetry not exported.** It joins PetalFlow traces by reference,
  and the deployment supplies its exporter.
- **Platform-specific gates.** The Phase 2 and Phase 3 gates need Linux,
  and the Phase 6 gate needs Chromium.
