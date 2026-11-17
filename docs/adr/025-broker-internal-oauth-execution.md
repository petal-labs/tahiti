# ADR-025: OAuth tokens remain inside trusted broker execution

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-023 gives workloads opaque credential references, and ADR-024 authorizes
an exact connector action without resolving credential material. The next
boundary must resolve and use a short-lived OAuth bearer token while ensuring
that guest-visible tool results, errors, debug snapshots, process arguments,
environment, and generic workspace state never receive a reusable token.

Connector calls may have side effects. Credential refresh, cancellation, and
provider failures therefore need stable outcomes that say whether retry can
duplicate a privileged operation.

## Decision

The `tahiti-broker` crate executes one consumed `ApprovedBrokerAction` through
a trusted `OAuthTokenResolver` and `BrokerConnector`. ADR-026 defines the exact
approval binding that produces this non-cloneable dispatch wrapper.

### Token boundary and lifecycle

`OAuthAccessToken` owns a bounded bearer value in zeroizing memory and is not
serializable or cloneable. Its debug representation is always redacted. Only
the trusted connector callback can borrow the bearer value. The resolver
receives the already-authorized opaque credential reference and connector
name; it does not receive guest-supplied identity.

Every token carries an explicit `Issued` or `Refreshed` lifecycle state and an
expiry. The executor rejects tokens that are expired, live longer than five
minutes, or outlive the authorization's lease. Resolver failures distinguish
credential unavailability from refresh failure without exposing provider
details or token material.

The broker does not place tokens in environment variables, process arguments,
logs, errors, traces, serialized values, or workspace persistence. This issue
adds no token persistence or SQL queries.

### Connector execution and projection

`ConnectorInvocation` is derived only from the exact authorized connector,
action, resource, and destination. Connector identity must match the
authorization before token resolution. `ConnectorOutput` is bounded to 32
validated fields and 16 KiB total, has redacted debug output, and zeroizes its
values when dropped.

`ResponseProjection` is fixed when the trusted executor is configured. It
copies only named fields into the serializable `BrokerToolResult`; all other
provider fields are discarded. A selected value containing the bearer token
is rejected rather than returned. This exact-value check is defense in depth;
connectors remain trusted components and must never encode or transform
credential material into output.

Execution consumes the approval decision from ADR-026, which wraps the
authorization decision from ADR-024 after both external audits were recorded
successfully. No
connector call occurs when trusted time, authorization lifetime, connector
routing, token resolution, or pre-dispatch cancellation is uncertain.

### Retry, cancellation, and partial failure

The executor never retries automatically. Each error exposes one of three
retry classifications:

- `Safe`: dispatch did not begin, so the caller may reauthorize and retry;
- `Never`: the provider rejected the action deterministically; or
- `Unsafe`: dispatch began and the side-effect outcome may be complete or
  unknown.

Cancellation before dispatch is `Safe`. Once the connector is called, a
connector cancellation, unknown outcome, invalid response, or rejected
projection is `Unsafe`; the broker does not claim that a provider side effect
was rolled back. The connector receives the cancellation token so a concrete
adapter can stop cooperative work, but must still report an honest outcome.

Immediate connector/grant revocation, restart-persistent revocation state, and
outage retry coordination are intentionally deferred to issue #30.

## Evidence

`crates/tahiti-broker/tests/oauth_execution.rs` covers:

- a fake connector receiving an authorized, short-lived refreshed token;
- a guest receiving only the configured response projection;
- token expiry, excessive lifetime, lease-bound lifetime, unavailability, and
  refresh failure;
- pre-dispatch cancellation and expired authorization;
- safe, never, and unsafe retry outcomes without automatic retry;
- uncertain connector cancellation and partial response failure;
- clock and connector-routing uncertainty before token resolution;
- rejection of token material in a selected output field;
- strict bounds and validation for tokens, projections, and connector output;
  and
- absence of reusable tokens from serialized results, errors, debug snapshots,
  environment, and process arguments.

Reproduce with:

```sh
cargo test -p tahiti-broker --test oauth_execution
```

## Consequences

Concrete OAuth providers and connectors implement trusted traits without
changing the guest protocol. A malicious connector can observe the credential
needed for its call and is therefore part of the trusted computing base. It
must be reviewed and deployed outside the guest.

Guest results are deliberately smaller than provider responses. Adding a new
guest-visible field requires an explicit projection change and remains subject
to validation, size limits, redaction, and token-content rejection.
