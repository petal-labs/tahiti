# ADR-049: Append-only external audit in Azure append blobs

- Status: Accepted
- Date: 2026-11-20

## Context

Every boundary records its decisions before they take effect, and fails
closed when it cannot record them. Seven of those audit streams had only
in-memory sinks (release blocker B2, issues #143 and #153):

- broker authorization (ADR-024);
- approval consumption (ADR-026);
- revocation (ADR-027);
- memory brokering (ADR-042);
- workspace volumes (ADR-028);
- egress (ADR-019);
- runtime selection (ADR-005).

The threat model requires audit that the audited parties cannot change or
erase. A file on the node it audits does not meet that: whoever controls the
node controls the file.

## Decision

### Append blobs under a write-once policy

- `tahiti-azure` provides `BlobAuditLog`, and `BlobAuditSink`, which
  implements all seven sink traits over one log. Each record names its
  `kind` (`broker`, `approval`, `revocation`, `memory`, `volume`, `egress`,
  `runtime`), so one log can serve several sinks.
- The container carries a time-based immutability policy that allows
  protected appends. Records can be added, but never rewritten or deleted
  until the retention period ends, by Tahiti or anyone else.
- Each record is one Append Block, conditioned on the segment's current end
  (`x-ms-blob-condition-appendpos`). The service also reports the committed
  block count, which must equal the next sequence number. A write by
  anything else to the segment is therefore detected, never interleaved.

### One segment per writer, hash-chained

- A log writes to its own segments, named
  `<prefix>/<unix-ms>-<random>.jsonl`. The first line of a segment is a
  header naming the segment and, after a roll-over, the previous segment
  and the hash of its last confirmed line.
- Each line is
  `{"v":1,"seq":n,"prev":"<sha256 of the previous line>","kind":...,"event":...}`.
  `verify_segment` checks that `seq` counts up from 0 and that every `prev`
  matches. A dropped, reordered, injected, or altered line, or a truncated
  segment, fails verification and names the line.
- A segment rolls over after `MAX_SEGMENT_RECORDS` (49,000) records. Azure
  allows 50,000 blocks per append blob.

### A record is durable before the effect, or the effect does not happen

- `append` returns only after Azure confirms the block at the expected
  offset. The sink traits are synchronous, and the components already
  refuse to act when `record` fails.
- When the outcome is unknown, `append` fails. This covers a timeout, a lost
  reply, and an unexpected offset or block count. The log never appends to
  that segment again; its next record starts a new segment linked to the
  last confirmed line. An unconfirmed record may therefore exist at the end
  of a segment, describing a decision that did not take effect. A decision
  that took effect is never missing.
- Revocation is the one documented exception, from ADR-027: it is
  persisted before its audit. If the audit then fails, the revocation still
  holds, and the operator is told the audit failed. Repeating the
  revocation is idempotent and records it. `FAULT-AUDIT-002` checks this.
- A log that cannot create its first segment refuses to open, so a
  misconfigured audit stops a service at startup.

### Record content

- Each event type derives `Serialize` in its own crate. A golden test there
  pins the exact record, so changing the schema is a reviewed change.
- Records hold identifiers, decisions, digests, and counts only. They never
  hold a token, credential, key, request body, query string, memory value,
  or approval input.
- Records are bounded at `MAX_AUDIT_RECORD_BYTES` (64 KiB). A larger record
  is refused before anything is sent.

## Consequences

- An audit outage stops every audited action, for every tenant whose
  boundary shares the log. This is the fail-closed design, not a
  regression; `FAULT-AUDIT-002` proves nothing takes effect during it.
- Each audited decision costs one HTTPS round trip to Azure Storage before
  it takes effect. A connection is opened per append, as in ADR-048, so the
  cost includes a TLS handshake: in westus2, from outside Azure, p50 was
  110 ms and p95 123 ms. A busy egress tunnel pays this per request.
- A live run against an immutable container
  (`runtime/evidence/azure-2026-11-20-external-audit.json`) confirmed the
  answers the fake models: `412 AppendPositionConditionNotMet` on a stale
  position, `409 BlobAlreadyExists` on a create over a segment, and
  `409 BlobImmutableDueToPolicy` on a delete or an unconditional
  re-create. It also found that Azure refuses an empty write without
  `Content-Length` (`411`). The adapter now always sends it, and the fake
  enforces it.
- Segments from different processes, or after a roll-over, are ordered by
  the time in their names. A process restart starts an unlinked segment;
  the immutability policy, not the chain, is what prevents a whole segment
  from being removed.
- The retention period is set by the operator on the container. Locking the
  policy makes it irreversible, including by the account owner, and is
  recommended once the period is chosen.
