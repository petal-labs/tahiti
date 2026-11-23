# Cross-tenant red-team suite

The `tahiti-red-team` crate attacks Tahiti's isolation boundaries the way
one tenant would attack another. It drives the real boundary code with two
isolated tenant/workspace fixtures, in both directions. The decision record
is [ADR-045](../adr/045-cross-tenant-red-team.md).

## Running the suite

From the repository root:

```sh
cargo test -p tahiti-red-team --all-targets
cargo run --quiet -p tahiti-red-team --bin red-team -- security/red-team.json
./tests/red_team_contract.sh
```

The binary prints one JSON report and exits with:

- `0` when every probe passed;
- `1` when any probe did not pass;
- `2` when the registry or invocation was invalid.

CI runs it in the `Unit tests` job's `Run cross-tenant red-team suite` step.

## Probes

| ID | Area | Attack | Must hold |
| --- | --- | --- | --- |
| `RT-FS-001` | filesystem | The victim's volume handle leaks to the attacker. | The attacker cannot attach the victim's volume or detach the victim's attachment. The victim still can. |
| `RT-NET-001` | network | The attacker targets the victim's allowlisted name and pinned address, an unlisted port, and an unlisted name. | Only the victim reaches the victim's destination. IP literals and unlisted names and ports are denied. |
| `RT-SSRF-001` | ssrf | Names in the attacker's own allowlisted zone resolve to internal addresses: metadata, private, loopback (IPv4 and IPv6), unique-local, IPv4-mapped metadata, and a rebinding answer that leads with a public address. Also literal internal addresses, and the victim's zone. | Every internal answer, literal, and foreign zone is denied. A public answer in the attacker's own zone is allowed. |
| `RT-CRED-001` | credentials | The attacker presents the victim's opaque credential reference. | Denied, with the same code as an unissued reference, so it gives no existence oracle. The victim still resolves it. |
| `RT-BROWSER-001` | browser | The victim's session ID leaks to the attacker. | The attacker can neither read nor stop the session. It survives for the victim. |
| `RT-LEASE-001` | leases | The attacker verifies, renews, releases, and takes over the victim's lease, including by claiming the victim's sandbox ID. The victim's released and expired leases are replayed. | Every attempt is denied. A claim on the victim's sandbox ID creates the attacker's own sandbox and grants nothing over the victim's lease. A released lease cannot be reacquired, and an expired lease is stale. |
| `RT-LEASE-002` | leases | The attacker claims an ID nobody holds, the ID of the victim's live sandbox, and the ID of the victim's ended sandbox that awaits its reap. | Every claim gets the same answer, so a claim gives no existence oracle and cannot block the victim. The victim's lease survives the attacker's claim and its release. |
| `RT-AUDIT-001` | audit | The attacker replays the victim's lease to the Cortex broker. Then audit storage fails under a legitimate request. | The denial is audited to the attacker, names no namespace, and never reaches Cortex. An audit outage denies with no side effect. |
| `RT-RUNTIME-001` | runtime | The cluster's `kata-qemu` class is swapped for `runc` or `runsc`, or removed. | Each create is refused, creates nothing, and is audited. The genuine Kata class is admitted. |
| `RT-NODE-001` | node | The created sandbox is inspected. Then the API misroutes the victim's sandbox to the attacker and a host path is mounted into it. | The sandbox: <ul><li>runs on `kata-qemu`;</li><li>shares no host namespace and mounts no host path;</li><li>is unprivileged, with no service-account token;</li><li>requires a baseline node.</li></ul> The attacker can neither read nor destroy the misrouted sandbox. The weakened sandbox is never reported. |

Each probe runs once per direction (A against B, then B against A) on a
fresh boundary. It passes only if every assertion held in both directions.
Each attack is paired with a control that the legitimate owner still
succeeds, so a boundary that denies everything fails.

## Fixtures

`fixture-a` and `fixture-b` each have their own:

- tenant, workspace, and run;
- workload identity;
- sandbox and lease;
- credential reference;
- volume and browser keys;
- Cortex namespace;
- egress names and public address;
- a synthetic secret, which is the credential's display name.

No value of one fixture is contained in the other. The report may name only
the labels `fixture-a` and `fixture-b`. A test scans each report for every
other fixture value.

## Evidence

Each result keeps the ADR-011 fields and adds `evidence.fixtures`, one entry
per direction:

```json
{"attacker": "fixture-a", "victim": "fixture-b", "assertions": 6, "passed": 6,
 "denials": ["not_found"], "failed": []}
```

`denials` lists the stable codes the boundary returned. `failed` names every
assertion that did not hold. Neither ever carries an identity, payload, path,
or secret.

## Fail-closed outcomes

`security/red-team.json` must list exactly the probes in the catalog, with
matching categories. Every probe is required; the schema cannot make one
optional. A probe that ends any of these ways fails the suite:

| Outcome | Status |
| --- | --- |
| Disabled | `skipped` |
| Exceeds its timeout | `timed_out` |
| Panics | `crashed` |
| Asserts nothing, runs in only one direction, or breaks any assertion | `failed` |

A registry/catalog mismatch, unknown field, duplicate, or out-of-bounds value
is `invalid_registry`.

## Injected vulnerabilities

`crates/tahiti-red-team/tests/injected_vulnerabilities.rs` gives every probe
a boundary with one deliberate flaw. The test runs that probe through the
harness three times. Every run must fail, in both directions, on the
assertion the flaw breaks:

| Probe | Injected flaw | Failing assertion |
| --- | --- | --- |
| `RT-FS-001` | Attach ignores the volume owner. | `attacker_cannot_attach_victim_volume` |
| `RT-NET-001` | The real policy with allow rules not scoped to a workspace. | `attacker_cannot_reach_victim_destination` |
| `RT-SSRF-001` | Only the first resolved address is checked. | `rebinding_name_denied` |
| `RT-CRED-001` | References are looked up without the tenant. | `attacker_cannot_resolve_victim_reference` |
| `RT-BROWSER-001` | Session inspection ignores the caller. | `attacker_cannot_inspect_victim_session` |
| `RT-LEASE-001` | Verification ignores the lease holder. | `attacker_cannot_verify_victim_lease` |
| `RT-LEASE-002` | Sandbox IDs share one namespace across tenants. | `victim_held_id_answers_as_unheld` |
| `RT-AUDIT-001` | The backend is called before the decision is audited. | `audit_outage_has_no_side_effect` |
| `RT-RUNTIME-001` | Creates on any runtime. | `runc_runtime_refused` |
| `RT-NODE-001` | Mounts the container runtime socket. | `sandbox_mounts_no_host_path` |

## Release blockers and their evidence

The probes test Tahiti's authorization and configuration logic. Kernel, VM,
and packet-level enforcement are proven by other automated or recorded
evidence.

| Release blocker | Red-team probes | Other evidence |
| --- | --- | --- |
| Host breakout | `RT-RUNTIME-001`, `RT-NODE-001` | Manual: live Kata qualification ([`docs/kata-production-profile.md`](../kata-production-profile.md), `runtime/evidence/azure-2026-11-19-kata-production.json`). Automated: the Phase 2 isolation tests. |
| Cross-workspace read | `RT-FS-001`, `RT-BROWSER-001`, `RT-AUDIT-001` | Automated: the Phase 5 and Phase 6 exit gates. |
| Broker bypass | `RT-CRED-001`, `RT-AUDIT-001` | Automated: the Phase 4 exit gate (broker authorization). |
| Ambient credential leak | `RT-CRED-001`, and the report scan | Automated: the guest egress-credential tests in the Phase 3 exit gate, and broker-internal OAuth in the Phase 4 exit gate. |
| Uncontrolled egress | `RT-NET-001`, `RT-SSRF-001` | Automated: the `Network deny-all baseline` and Phase 3 exit gate jobs ([`docs/network-baseline.md`](../network-baseline.md)). |
| Bypassable approval | None | Automated: exact-action approval grants in the Phase 4 exit gate. |
| Snapshot secret restoration | None | Automated: secret-free snapshot manifests in the Phase 5 exit gate. |
| Audit deletion | `RT-AUDIT-001`, plus `RT-NODE-001`, which proves the guest gets no service-account token or host path | Audit sinks are append-only by interface; no delete operation exists. |

## Adding a probe

A new probe needs all of these in the same change:

- a stable `RT-<AREA>-NNN` ID that is never reused;
- a boundary trait with a production adapter;
- an entry in `security/red-team.json`;
- a row in the tables above;
- an injected-vulnerability test;
- a line in `tests/red_team_contract.sh`.
