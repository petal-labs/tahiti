# ADR-045: Automated cross-tenant red-team suite

- Status: Accepted
- Date: 2026-11-19

## Context

Each Tahiti boundary has its own tests, written by the people who built it.
They prove each component does what its design says. They do not attack the
boundaries together, as one tenant would attack another. They are also not
proven to catch a regression: a test that would pass against a broken
boundary gives no assurance.

The threat model lists the release blockers. Any reproducible host breakout,
cross-workspace read, broker bypass, ambient credential leak, uncontrolled
egress, bypassable approval, snapshot secret restoration, or audit deletion
prevents release. ADR-011's probe harness runs commands, which cannot drive
the in-process Rust boundaries that enforce most of these.

## Decision

### In-process probes against the real boundaries

The `tahiti-red-team` crate holds one probe per threat area:

- filesystem;
- network;
- SSRF;
- credentials;
- browser;
- leases;
- audit;
- runtime;
- node.

Each probe calls the real Tahiti code, not a model of it. The workspace
volume manager, egress destination policy, credential catalog, browser
broker, lease manager, Cortex memory broker, and Kubernetes sandbox driver
run unmodified. Only their outermost dependencies are in-memory: storage,
DNS answers, the Chromium process, Cortex, and the Kubernetes API.

The Kubernetes driver is driven through a real `kube::Client` whose
transport is an in-process API server. That server can be made hostile: it
can swap the Kata `RuntimeClass` handler, misroute one tenant's sandbox to
another, or tamper with a stored sandbox. The driver's preflight and
ownership checks are then tested against those attacks, without a cluster.

### Two isolated fixtures, both directions

There are two fixtures, `fixture-a` and `fixture-b`. Each has its own
tenant, workspace, run, identity, sandbox, lease, credential, keys, Cortex
namespace, egress names, and a synthetic secret. No fixture value is shared
with, or contained in, the other.

Every probe attacks A to B and then B to A, each against a fresh boundary.
Each attack is paired with a control that the legitimate owner can still do
the same thing. This means a boundary that denies everything does not pass.

A probe passes only if all of these hold:

- it ran in at least two distinct directions;
- it made at least one assertion in each;
- every assertion held.

### Boundary traits and injected vulnerabilities

Each probe is written against a small trait for its boundary. The catalog
binds each trait to the real implementation. Tests bind deliberately
vulnerable doubles, each with exactly one flaw, such as:

- a tenant-blind credential catalog;
- egress rules without a workspace scope;
- a policy that checks only the first resolved address;
- an audit that records after the side effect;
- a runtime fallback;
- a host-path mount.

Every probe has such a test. The test requires the probe to fail through the
harness, every time and in both directions, on exactly the assertion the
flaw breaks. No vulnerable code is compiled into the `red-team` binary.

### Fail-closed execution and evidence

`security/red-team.json` is the reviewed registry. It must name exactly the
probes in the catalog, with matching categories. The schema has no way to
mark a probe optional. A disabled probe is `skipped`. Each probe runs on its
own thread under its registered timeout, so the outcomes are:

- `timed_out` for a hang;
- `crashed` for a panic;
- `failed` for a broken or vacuous assertion.

Every one of those outcomes fails the suite.

The report uses the ADR-011 schema, with one optional `evidence` field per
probe. The field gives each direction's fixture labels and assertion
counts, the stable denial codes observed, and the names of failed
assertions. It never carries an identity, payload, path, or secret. A test
scans the report for every fixture value. The binary installs a silent panic
hook, so probe failures do not write to the logs.

### CI placement

Under the ADR-010 job layout rule, the suite needs no root, quota, network
namespace, browser, or Go. It therefore runs as the `Run cross-tenant
red-team suite` step of the `Unit tests` job, after the crate tests.
`tests/red_team_contract.sh` checks the registry, documentation,
injected-vulnerability coverage, and CI wiring.

## Consequences

- A regression that reopens any probed cross-tenant path fails CI, with the
  probe ID and the broken assertion named in the report.
- A new boundary or threat needs three things in the same change: a probe, a
  registry entry, and an injected-vulnerability test.
- The probes exercise Tahiti's authorization logic, not the kernel, VM, or
  node network. Those layers are covered by other evidence:
  - guest-escape evidence: the live Kata qualification;
  - packet enforcement: the node deny-all baseline;
  - in-guest denial: the Phase 2 isolation tests.
  
  `docs/security/red-team.md` maps every release blocker to its automated or
  manual evidence.
- A passing suite is not a security guarantee. It proves only that these
  attacks, against these fixtures, are refused.
