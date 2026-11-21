# ADR-054: A non-blocking OTLP log exporter for Tahiti telemetry

- Status: Accepted
- Date: 2026-11-20

## Context

The Rust brokers produce schema v1 telemetry events through
`ObservedAudit` (ADR-043). Only an in-memory `TelemetrySink` existed, so the
events reached no backend (release blocker B2, issues #143 and #157).

`ObservedAudit` calls `emit` inline, right after the authoritative audit
has recorded the decision. ADR-043 requires that telemetry never fail,
delay, or change the audited operation. An exporter that sent a request
from `emit` would put the collector's latency into every broker decision.

## Decision

### `emit` only queues

`OtlpLogExporter` implements `TelemetrySink`:
- `emit` clones the event into a bounded queue and returns at once.
- When the queue is full, `emit` refuses the event and counts it in
  `queue_full`. `ObservedAudit` counts the same refusal in its `dropped`.
- One worker thread collects batches and sends them. Nothing else in the
  process waits on it.
- A batch is sent when it reaches its size or its flush interval, or when
  the caller flushes or shuts the exporter down.

### OTLP/HTTP JSON logs over TLS 1.3

- Each batch is one `POST /v1/logs` with `Content-Type: application/json`.
- Requests go only to the configured HTTPS origin, trusting only the
  configured roots, with TLS 1.3. A bearer token from a `TokenSource` is
  sent if configured.
- Each record holds only:
  - `timeUnixNano` and `observedTimeUnixNano`;
  - a severity from the outcome: `INFO` for success, `WARN` for a denial,
    `ERROR` for a failure;
  - the event name as the body;
  - exactly the event's schema v1 attributes, in schema order.
- The resource holds only `service.name`, a short lowercase code. The scope
  is `tahiti.telemetry` at the schema version.
- No other field is added, so the exporter cannot weaken ADR-043's
  redaction.

### Every lost record is counted, and only OTLP's retryable failures retry

| Answer | Result |
| --- | --- |
| `200`, empty or without a partial success | `exported` |
| `200` with `partialSuccess.rejectedLogRecords` | The rejected count, capped at the batch, is `rejected`; the rest is `exported`. |
| `200` with an answer that cannot be read, or over `MAX_OTLP_RESPONSE_BYTES` (64 KiB) | `failed`: nothing was confirmed. |
| `429`, `502`, `503`, `504`, no connection, an interrupted request, a timeout, or no credential | Retried up to `MAX_OTLP_ATTEMPTS` (3) in all. The delay doubles from `DEFAULT_OTLP_RETRY_DELAY` (500 ms), or is the collector's `Retry-After`. Then `failed`. |
| A `Retry-After` over `MAX_OTLP_RETRY_AFTER` (5 s) | `failed` at once, so one slow collector never stalls every later batch. |
| `400`, `401`, `403`, `404`, `413`, a redirect, or any other status | `failed`, never retried or followed. |

- Each attempt, the credential included, has a deadline of `OTLP_TIMEOUT`
  (10 s).
- A retry can deliver a record twice. Every event carries a unique
  `tahiti.event.id`, so a backend can remove duplicates.

### Bounds and secrecy

- The queue holds `DEFAULT_OTLP_QUEUE` (2,048) events by default, and at
  most `MAX_OTLP_QUEUE` (65,536).
- A batch is at most `MAX_OTLP_BATCH` (512) records.
- The flush interval is 1 s by default, and at most 60 s.
- `Debug` output names the endpoint, the service name, and the counts,
  never the credential. The exporter writes no logs.

## Evidence

`crates/tahiti-otlp/tests/otlp_exporter.rs` runs against an in-process
OTLP/HTTP collector over TLS. It covers:
- the exact record encoding, including that no raw identifier or credential
  leaves the process;
- bearer authentication, and a refused credential sent once;
- `emit` returning at once against a stalled collector, with the full queue
  counted;
- retries with backoff, and `Retry-After` within its cap;
- refusals and redirects sent once;
- partial success, and malformed, oversized, and empty answers;
- an unreachable collector, and an unavailable credential sending nothing;
- recovery after a stall;
- bounded batches, and draining at shutdown;
- configuration bounds and redaction.

`FAULT-TELEMETRY-001` (`crates/tahiti-recovery/src/telemetry.rs`) runs the
broker authorizer through `ObservedAudit` while the collector fails, refuses
the exporter, or stalls:
- decisions and the authoritative audit are unchanged;
- the outage window is counted as `failed`;
- decisions export again after recovery.

A live run (`runtime/evidence/otlp-2026-11-20-log-exporter.json`) used a
real OpenTelemetry Collector with a TLS 1.3 OTLP/HTTP receiver and bearer
authentication:
- every record reached the collector's file output with exactly its schema
  attributes;
- a wrong token was refused and counted.

Reproduce with:

```sh
./tests/otlp_exporter_contract.sh
cargo test -p tahiti-otlp --all-features
```

## Consequences

- **Telemetry is best effort.** A long collector outage loses that window's
  telemetry, but never a decision or its audit; `stats` says how much was
  lost. The external audit (ADR-049) remains the complete record.
- **Memory is bounded.** At most the queue and one batch are held.
- **Shutdown.** A deployment calls `shutdown` to drain the queue and read
  the final counts. Dropping the exporter stops accepting events; the worker
  drains the queue in the background, and nothing waits for it.
- **Logs only.** Spans and the `tahiti.events` counter are still produced
  only by the Go integration.
