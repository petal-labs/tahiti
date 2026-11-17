# ADR-022: Egress accounting and per-workspace quotas

- Status: Accepted
- Date: 2026-11-17

## Context

Since ADR-021, every guest request and every byte to an allowlisted
destination passes through the egress proxy as HTTP/1.1. Budgets must be
enforced there, outside the guest. Parallel tunnels, parallel streams, and
retries must not be able to overshoot them. Audit must correlate each request
with its run, lease, policy decision, destination, status, and byte count. It
must not contain credentials, sensitive query values, or response content.

## Decision

### Limits

`EgressQuotas` holds a default `EgressLimits` and up to 1,024 per-workspace
overrides, keyed by tenant and workspace. Every limit is non-zero:

| Limit | Default | Bound |
| --- | --- | --- |
| `window` | 1 hour | ≤ 7 days |
| `requests` per window | 1,000 | — |
| `bytes` per window (request + response bodies) | 1 GiB | — |
| `concurrent_tunnels` | 16 | — |
| `tunnel_duration` | 10 minutes | ≤ 24 hours |

Windows are fixed and aligned to the trusted clock. Request and byte counts
reset at each boundary; open tunnels do not.

### Enforcement

The proxy holds the authoritative counters in memory. Every reservation
happens under one lock *before* the request or bytes move, so concurrent
streams cannot overshoot. A poisoned lock refuses everything.

- **Tunnels.** After identity and destination policy, a `CONNECT` is admitted
  only if the workspace still has request and byte budget and a free tunnel
  slot. Otherwise it gets 429 and `quota_exceeded`. The slot is freed when
  the tunnel ends. A tunnel closes at `tunnel_duration` (`quota_exceeded:
  duration`), and when its grant or lease ends, as before.
- **Requests.** Each request inside a tunnel, retries included, counts before
  it is forwarded. Past the budget it gets a stable, empty 429
  (`quota_exceeded: requests`).
- **Bytes.** Request and response bodies pass through a metering body that
  reserves each chunk. At the budget it releases exactly the remaining bytes
  and then fails, which truncates the message and closes the tunnel
  (`quota_exceeded: bytes`). An upload cut this way returns 429. Later
  requests and tunnels get 429 until the window resets.

The packet baseline (ADR-018) still admits pods only to the proxy, so these
budgets cannot be bypassed by going around it.

### Audit

Records are tenant-scoped through their subject and correlated by a
per-proxy tunnel id shared by the tunnel's `allowed` decision (with its
resolved and pinned addresses) and every request inside it:

- `request_started` is recorded before forwarding. A request that cannot be
  recorded is answered 503 and never forwarded.
- `request_completed` is recorded when the response finishes or is
  abandoned. It carries the method, path, status, bytes up, bytes down,
  duration, and per-tunnel sequence number.
- The path has its query and fragment removed and is capped at 256 bytes.
  Headers (including `Authorization` and `Cookie`), query values, userinfo,
  and request and response bodies are never recorded.

## Evidence

`crates/tahiti-egress/tests/egress_quota.rs` covers:

- the stable 429 for the request cap, and its reset at the next window;
- exact byte truncation and tunnel closure;
- uploads counted against the byte cap;
- per-workspace concurrency, slots freed on close, and independent
  workspaces;
- tunnel duration;
- eight parallel tunnels with retries, which never deliver more than the byte
  cap or pass more requests than the request cap, with every byte counted
  exactly once;
- request records that correlate with the policy decision and contain no
  secrets;
- path capping;
- fail-closed start records;
- limit validation.

Ten mutations that loosened these were each caught.

## Consequences

Counters live in one proxy process. A restart resets the current window, and
several proxy replicas would each enforce their own budget until counters
move to a shared store. Only body bytes are counted, because head size is
already bounded per request. Records are written through the
`EgressAuditSink`. Making them immutable and append-only is the sink's
responsibility, and storage outside the proxy host is a deployment concern.
