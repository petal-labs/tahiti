# ADR-019: Authenticated egress proxy identity

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-007 routes guest egress through an application proxy that applies
destination policy. The proxy must know which tenant, workspace, run,
sandbox, and lease each request belongs to. It must learn that without
trusting anything the guest sends: headers, source addresses, or
self-declared identifiers. Only guests whose lease was granted egress may
reach the proxy at all. Identity must expire and rotate with the lease. A
refused request must never fall back to a direct network path.

## Decision

### Credential

- The manager decides egress at issue time:
  `GuestCredentialIssuer::issue_with(…, IssueOptions { egress: true })`.
  Only then does the bundle carry a guest egress client certificate, and
  only then does the manager receive an `EgressGrant` (scope
  `network.egress`) to register with the proxy. An unscoped guest has no
  proxy credential at all.
- The egress certificate is lease-bound, like the channel certificates. It
  expires at the earliest of the lease expiry, the authorization expiry, and
  15 minutes, and rotates with the bundle. Its name is
  `g-<binding>.egress.guest.tahiti.internal`, never the channel binding name.
  A guest therefore cannot present its egress certificate to its own helper
  as the manager, and the channel's manager certificate is not an egress
  identity.
- The proxy's server certificate (`proxy.egress.guest.tahiti.internal`) comes
  from the same in-memory authority, lives at most 15 minutes, and is
  rotated with `EgressProxy::rotate`.

### Request handling (`tahiti-egress`)

1. **Transport.** Mutual TLS 1.3 only. A client certificate chaining to the
   authority is required, and expiry is checked against the trusted clock.
2. **Identity.** The verified certificate must be valid for the name of a
   registered grant. The grant must be unexpired, and its lease must still be
   the owner's live lease (`LeaseManager::active_lease`). Registration itself
   requires a live lease, an unexpired grant, and a name that matches the
   lease binding. The subject (tenant, workspace, run, sandbox, lease) is
   taken from the grant. No header, address, or request field contributes to
   identity.
3. **Request.** Only a CRLF-framed `CONNECT host:port HTTP/1.1` head of at
   most 8 KiB and 64 headers is accepted. The head is read before replying,
   so a refusal is delivered rather than reset, but it is not parsed until
   identity is bound. Header values are ignored.
4. **Policy.** A `DestinationPolicy` decides only for an authenticated, live
   subject and returns the exact address to connect to. The default is
   `DenyAll`. `ResolvingPolicy` adds proxy-side DNS and IP controls (ADR-020).
5. **Audit.** Every decision with a known subject or destination is recorded
   before any upstream connection. A failed record refuses the request
   with 503.
6. **Tunnel.** An allowed tunnel is re-checked every 100 ms and closed when
   its grant is revoked or expires, or its lease ends. Since ADR-021 a tunnel
   carries intercepted HTTP/1.1, never opaque bytes.

Refusals carry no detail: 403 for identity and policy, 400 or 405 for
malformed requests.

### No direct fallback

The node baseline (ADR-018) gains its only exception, `--proxy ADDR:PORT`.
It admits TCP from sandbox pods to exactly the proxy address and port, plus
established replies from that port, and nothing else. The proxy runs off
sandbox nodes. A refused request leaves the guest exactly where the baseline
puts it: with no route anywhere else.

## Evidence

- `crates/tahiti-egress/tests/egress_proxy.rs` covers:
  - a valid scoped guest is tunneled and recorded;
  - default deny-all;
  - forged identity headers are ignored;
  - missing, unscoped, foreign-authority, and unregistered identities are
    refused;
  - cross-workspace, revoked, and released leases are refused;
  - expiry and rotation of both the guest and proxy certificates;
  - a tunnel closes when its lease ends;
  - bounded parsing;
  - audit fail-closed;
  - grant registration rules.
- Mutations each caught by their own test: skipping the request-time lease
  check, accepting a certificate for any grant, removing the tunnel lease
  watch, bypassing policy, ignoring audit failure, and registering expired
  grants.
- The baseline fixture proves that a guest reaches only the proxy address and
  port. Other ports, UDP, and ICMP to the proxy host, and every other target,
  are denied. The proxy host logs any off-port arrival, so one-way leaks are
  caught too.

## Consequences

The guest egress key lives in the bundle, which commands in the guest can
read. It authenticates only that sandbox's own lease, and the baseline lets
it reach only the proxy, so a stolen copy grants nothing beyond what the
guest already has. The guest-side forwarder that lets ordinary tools use the
proxy, and the manager-side registration, are ADR-059: the proxy runs in
the service process, and `--proxy` also takes the service nodes' pod range. Egress decisions are recorded per request. Per-workspace byte
accounting and caps are #24.
