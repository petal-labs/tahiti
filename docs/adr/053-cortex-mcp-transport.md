# ADR-053: The Cortex MCP transport behind an authenticating proxy

- Status: Accepted
- Date: 2026-11-20

## Context

The memory broker (ADR-042) reaches Cortex through `CortexTransport`, but
only test doubles implemented it (release blocker B2, issues #143 and #157).
Cortex speaks MCP over stdio or over a plain-HTTP SSE transport. It has no
TLS and authenticates no caller, so anything that reaches its port can name
any namespace.

## Decision

### Cortex sits behind an authenticating TLS 1.3 proxy

`CortexSseTransport` reaches Cortex's SSE transport only over HTTPS.
- It trusts only the configured roots, with TLS 1.3.
- Every request carries a bearer credential from a `TokenSource`. The
  deployment puts a proxy in front of Cortex that:
  - terminates TLS;
  - refuses any request without the credential;
  - strips the credential before forwarding;
  - passes the event stream through unbuffered.
- The proxy is the only route to Cortex. A network policy admits only the
  broker to the proxy, and only the proxy to Cortex.
- `CortexCredentialFile` reads the credential from a mounted secret on every
  call, so a rotated secret takes effect without a restart. A workload
  identity token works the same way, for a proxy that validates Entra
  tokens.

### One MCP session per call

Each call opens the event stream and reads the `endpoint` event. The
endpoint must be a path on the configured origin, so the credential never
goes anywhere else. Then the call:
1. sends `initialize` at protocol `2024-11-05`, and requires a revision whose
   `tools/call` it understands;
2. sends `notifications/initialized`;
3. sends exactly one `tools/call`, with the broker's `CortexCall` arguments
   unchanged;
4. reads the reply with the call's ID, ignoring server pings, notifications,
   and other events;
5. closes the stream.

No session outlives a call, so no state is shared between calls or tenants.

### Every failure says whether the call may have applied

| When | Error | Broker result | Why |
| --- | --- | --- | --- |
| Before `tools/call` was sent: no connection, stream or `initialize` refused, a foreign or missing endpoint, an unsupported protocol, the deadline, or cancellation | `Unavailable` | `cortex_unavailable`, `Safe` | Nothing could have run. |
| `401` or `403` from the proxy, at any stage | `Rejected` | `cortex_rejected`, `Never` | The credential is wrong; retrying changes nothing. |
| `tools/call` refused with `400`, `404`, or `413`, a JSON-RPC error, or a tool error | `Rejected` | `cortex_rejected`, `Never` | Cortex refused the call. Its message is never passed on. |
| A tool error that is exactly `version conflict` | `Conflict` | `version_conflict`, `Never` | A conditional write lost. |
| After `tools/call` was sent: `5xx`, the stream closing or failing, the deadline, or an unusable reply | `OutcomeUnknown` | `outcome_unknown`: `Unsafe` for a write, `Safe` for a read | The write may have landed. |
| Cancellation after `tools/call` was sent | `Cancelled` | `outcome_unknown`, as above | The call is abandoned, not undone. |

### Bounds and secrecy

- The transport returns the tool's `structuredContent`. The broker then
  applies its own reply checks (ADR-042), including `MAX_CORTEX_REPLY_BYTES`.
- One event holds at most `MAX_CORTEX_EVENT_BYTES` (1.06 MiB), because a
  reply carries its result twice. One stream is read for at most
  `MAX_CORTEX_STREAM_BYTES` (2.1 MiB).
- A call has one deadline from opening to reply, `CORTEX_TIMEOUT` (30 s) by
  default. Cancellation is checked every 20 ms while waiting.
- Errors carry only a code. The `Debug` output of the transport and the
  credential source names the origin and path, never the credential.

### An expected version of 0 is refused

Cortex treats an `expected_version` of 0 or less as no condition at all. A
write meant to create a key only if it is absent would therefore silently
overwrite it. `MemoryOperation::context_set` now refuses an expected version
of 0 as `invalid_request`, before anything reaches Cortex. Both test fakes
follow Cortex's rule.

## Evidence

`crates/tahiti-cortex/tests/cortex_transport.rs` drives the real namespace
broker through the transport, against an in-process Cortex MCP server over
TLS. It covers:
- reads, writes, and lists as one MCP session each, closed afterwards;
- namespace isolation;
- version conflicts;
- failures before the call, which are retry-safe;
- failures after the call, which are unknown for a write;
- refusals, whose messages are never passed on;
- oversized events and streams;
- server chatter, including a ping reusing the call's ID;
- prompt cancellation;
- unsafe endpoints, and credential handling.

`FAULT-CORTEX-001` (`crates/tahiti-recovery/src/cortex.rs`) recovers from
outages before and after the call. A live run
(`runtime/evidence/cortex-2026-11-20-mcp-transport.json`) used real Cortex
behind an nginx TLS 1.3 proxy that checked the bearer credential:
- writes, reads, lists, and conditional writes behaved as specified;
- the other tenant's namespace stayed empty;
- a wrong credential was `cortex_rejected`.

It also found the expected-version rule above.

Reproduce with:

```sh
./tests/cortex_transport_contract.sh
cargo test -p tahiti-cortex --all-features
```

## Consequences

- **Network cost.** Each memory operation costs one TLS stream and three
  posts. The live run's first write took 23 ms. A long-lived session would be
  faster, but it would share state between calls.
- **The proxy is part of the trust boundary.** If it is misconfigured to
  pass unauthenticated requests, Cortex is open to anything that can reach
  it.
- **No create-only-if-absent.** Until Cortex honours an expected version of
  0, a first write is unconditional. Concurrent writers that need one winner
  must start from a version that exists.
