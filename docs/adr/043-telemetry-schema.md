# ADR-043: Tahiti telemetry schema v1 and PetalFlow trace mapping

- Status: Accepted
- Date: 2026-11-18
- Amended: 2026-11-20 (Rust events are exported over OTLP, ADR-054, issue #157)

## Context

A PetalFlow run touches several Tahiti components, and operators need one
view of what the run did. The components:
- sandbox lifecycle, the `computer` tool, and its policy, in Go;
- the connector broker, the browser broker, artifact publication, and the
  Cortex memory broker, in Rust.

Each component already writes an authoritative, tenant-scoped audit record.
The activity was not visible together. PetalFlow's tracing ignored `tahiti.*`
events, and the Rust audit types each had their own shape.

Telemetry backends are often shared across tenants and kept for a long time.
Telemetry must therefore not weaken the redaction that audit enforces. It
must not link two tenants. It must stay observable when traces are sampled
away, and without relying on guest logs.

## Decision

### One schema, both languages

Schema v1 is implemented by the Rust `tahiti-telemetry` crate and by the Go
`integrations/petalflow/telemetry` package. An event is a closed name, an
outcome, stable codes, and keyed references.

| Attribute | Type | Meaning |
| --- | --- | --- |
| `tahiti.schema_version` | int | `1` |
| `tahiti.event.id` | string | `evt_` and 32 random hex characters, unique per event |
| `tahiti.event.category` | string | `sandbox`, `command`, `policy`, `broker`, `browser`, `artifact`, or `memory` |
| `tahiti.event.name` | string | A closed name per category (below) |
| `tahiti.event.outcome` | string | `success`, `denied`, or `failure`, derived from the name |
| `tahiti.run.ref` | string | Keyed reference to the run |
| `tahiti.sandbox.ref` | string | Keyed reference to the sandbox, scoped by run |
| `tahiti.request.ref` | string | Keyed reference to a broker or memory request, scoped by run |
| `tahiti.approval.ref` | string | Keyed reference to an approval, scoped by run (Go) |
| `tahiti.artifact.ref` | string | Keyed reference to an artifact, scoped by workspace binding (Rust) |
| `tahiti.reason` | string | A stable denial or failure code |
| `tahiti.action` | string | The action, such as `exec` or `context_set` |
| `tahiti.connector` | string | The broker connector, such as `github` (Rust) |
| `tahiti.policy.decision` | string | PetalFlow's policy decision for a command (Go) |
| `tahiti.generation` | int | The durable-resume worker generation (Go) |

**Names.** Each category has a closed set of event names:

| Category | Event names |
| --- | --- |
| `sandbox` | `sandbox.acquired`, `sandbox.acquire_failed`, `sandbox.released`, `sandbox.release_failed` |
| `command` | `command.completed`, `command.failed` |
| `policy` | `policy.denied` |
| `broker` | `broker.allowed`, `broker.denied` |
| `memory` | `memory.allowed`, `memory.denied` |
| `artifact` | `artifact.published`, `artifact.denied` |
| `browser` | one name per browser audit decision, for example `browser.navigate_authorized`, `browser.download_blocked`, `browser.download_published`, and `browser.denied` |

**Outcomes.** A name ending in `denied` or `blocked` is a denial. A name
ending in `failed` is a failure. Every other name is a success.

**Codes.** Reasons, actions, connectors, and decisions must be 1 to 64 bytes
of lowercase letters, digits, and `_ . : -`. Anything else, such as free
text, a URL, a path, or an address, is dropped rather than truncated.

### Redaction

Telemetry never carries any of the following:
- tenant, workspace, or lease;
- raw run, sandbox, request, approval, artifact, profile, or download IDs;
- credentials or keys;
- command arguments, paths, or file content;
- argument digests, which are guessable for short commands;
- Cortex namespaces, keys, or values;
- connector resources or destinations;
- error text.

The Go handler copies only an allowlist of payload fields, each validated.
The Rust mappings read only the audit accessors they need. Rust events and
spans have redacted `Debug` output.

### Keyed, scoped references

A reference is `ref:<kind>:<32 hex>`, the first 16 bytes of an HMAC-SHA256
over four fields:
- the domain `tahiti.telemetry.v1`;
- the kind;
- the scope;
- the value.

Each field is prefixed with its length as a big-endian u64, so no choice of
scope and value can produce another's input. The deployment key must be at
least 32 bytes.

Anyone holding the key can recompute a reference from an ID in the
authoritative audit. Nobody else can reverse or guess one.

References are scoped so that equal IDs in different tenants never share a
reference:
- **Run:** an empty scope. Run IDs are unique per deployment, because the
  durable-resume Guard (ADR-041) refuses to reuse a run ID.
- **Sandbox, request, and approval:** scoped by their run. Sandbox IDs come
  from configuration and repeat across tenants.
- **Artifact:** scoped by the tenant's workspace binding. Artifact IDs are
  content checksums, so identical files in two tenants would otherwise
  correlate. The browser mapping derives the same binding as artifact audit,
  so a published download joins its publication.
- **Path:** scoped by the same workspace binding. Used only in file
  operation audit (ADR-016, #77), never in a telemetry attribute.

`protocol/fixtures/telemetry/references-v1.json` holds shared test vectors,
under a public test key, that both implementations must reproduce.

### PetalFlow mapping (Go)

`telemetry.Handler` is a PetalFlow event handler, registered after
PetalFlow's `otel.TracingHandler` on the same event stream. For each of the
seven Tahiti lifecycle and `computer` events, it:
- starts one zero-duration span named `tahiti <event.name>`;
- makes it a child of the innermost active PetalFlow span: the tool span,
  then the node span, then the run span;
- attaches the Guard's post-run releases to the run span recorded at run
  start, so they stay in the run's trace even after PetalFlow ends that span.

Span status:
- A failure sets the span status to `Error`, with the reason code as its
  description.
- A denial is an outcome, not an error, so its status stays unset.

Tahiti spans carry no span events. Other `tahiti.*` kinds are never traced,
because the schema cannot redact them. They are counted in
`tahiti.events.unrecognized`.

### Audit-derived events (Rust)

The broker, memory, browser, and artifact crates implement `ToTelemetry` for
their audit events.

`ObservedAudit<S>` wraps an authoritative audit sink and implements each
crate's sink trait:
- **Audit first.** It records to the audit before emitting. If the audit
  fails, the error is returned and nothing is emitted, so telemetry never
  reports what audit did not keep.
- **Best effort.** A mapping or export failure is counted in `dropped()` and
  never fails, delays, or changes the audited operation.
- **Concurrency.** It is safe under concurrent use.

`TelemetrySink` is the export boundary, for example an OpenTelemetry log
exporter configured by the deployment.

### Sampling

- **Traces.** Tahiti spans follow the parent-based sampling of the PetalFlow
  trace they join; Tahiti never forces a trace to be kept.
- **Counter.** The `tahiti.events` counter has the attributes `category`,
  `name`, and `outcome`, and is never sampled. Every failure and denial is
  therefore counted even when its trace is dropped. Its attributes are
  low-cardinality and carry no references.
- **Audit.** Failure state comes from host-side events, never from guest
  logs. The external audit remains the complete, authoritative record.

## Evidence

- **Go,** in `integrations/petalflow/telemetry`:
  - `TestARunProducesOneCorrelatedTraceAcrossSandboxCommandAndPolicy` runs a
    real PetalFlow graph through the Guard against a fake Tahiti 1.6 server,
    with PetalFlow's own tracing handler. The acquire, command, and release
    spans are all in the run's trace, under PetalFlow spans, carry the same
    run and sandbox references, and contain no raw ID, lease, argument, or
    path.
  - `TestDenialsAndFailuresStayObservableWithoutGuestLogs` covers a denied
    command and a failed release. The denial and the error status are on
    spans, and the counter records both, with no server error text.
  - Unit tests cover:
    - the shared vectors;
    - the closed schema and the attribute allowlist;
    - free-text dropping;
    - unknown kinds;
    - post-run events joining the run trace;
    - required configuration.
- **Rust:**
  - **Schema,** in `crates/tahiti-telemetry/tests/telemetry_schema.rs`:
    - the shared vectors;
    - domain, scope, and field separation;
    - key checks;
    - the closed vocabulary;
    - code validation;
    - unique event IDs;
    - audit-first and best-effort ordering;
    - concurrent observation.
  - **Mappings,** in each of the four crates' `telemetry` modules: every
    decision and denial reason maps to v1, the references join, and the raw
    tenant, workspace, lease, credential, resource, destination, namespace,
    key, value, profile, download, and receipt never appear.
- **Mutation testing:** 25 mutants across Go and Rust, each breaking one
  guarantee, all fail the tests.

Reproduce with:

```sh
./tests/telemetry_contract.sh
cargo test -p tahiti-telemetry --all-targets
cargo test -p tahiti-broker -p tahiti-memory -p tahiti-browser -p tahiti-artifacts --lib telemetry
(cd integrations/petalflow && go test -race -v ./telemetry/)
```

## Consequences

- **One correlated view.** A run's sandbox, command, and policy activity
  appears in one trace. Broker, memory, browser, and artifact events join it
  through the same run, sandbox, request, and artifact references.
- **Key management.** Operators provision one reference key per deployment,
  to both the PetalFlow worker and the Rust brokers. Rotating it breaks
  correlation across the rotation, by design.
- **Export.** ADR-054 adds `OtlpLogExporter`, a `TelemetrySink` that exports
  the Rust events as OTLP/HTTP log records without ever blocking the audited
  operation.
- **No trace context.** No `traceparent` crosses the protocol. Rust events
  join PetalFlow traces through references, not span parents.
- **Adding events.** New events or attributes need a schema change on both
  sides, and a new vocabulary entry and test. Anything not in the schema is
  never emitted.

## Amendment: path references for file operation audit

`ReferenceKind::Path` (`ref:path:<32 hex>`) is a sixth kind, Rust only. The
`tahiti` service records it in its file operation audit instead of the
workspace path, scoped by the caller's workspace binding
(`ArtifactScope::workspace_binding`), so the same path in two tenants never
correlates. The service reads the deployment reference key from
`audit.reference_key` and refuses to start without one of at least 32 bytes.
Use the same key the brokers use. An investigator holding it can test a
suspected path. Nobody else can recover a path from a reference. No
telemetry attribute carries a path reference, so the cross-language vectors
are unchanged.
