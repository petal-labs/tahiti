# ADR-024: Broker action authorization by identity and exact scope

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-023 gives agents opaque credential references without exposing credential
material. Before a trusted broker can resolve or use one, every action must be
bound to authenticated identity, current lease ownership, the referenced
connection, connector, action, resource, and destination. Guest-supplied
tenant, workspace, or run claims would create a confused-deputy path, and an
unrecorded allow or denial would make privileged behavior unauditable.

This decision defines authorization only. It does not retrieve a provider
token or call a connector.

## Decision

The `tahiti-broker` crate implements an exact-match, default-deny boundary.

### Typed request

`BrokerActionRequest` contains only:

- a 128-bit opaque `request_id` (`req_` plus 32 lowercase hexadecimal
  characters) for retry and audit correlation;
- validated `lease_id` and `sandbox_id` values;
- the ADR-023 opaque `credential_id`;
- bounded `connector` and `action` identifiers;
- a bounded, canonical connector resource; and
- an exact HTTPS origin.

The JSON schema rejects unknown fields. In particular, tenant, workspace,
run, token, and secret fields cannot be asserted by the caller. Destinations
must be lowercase multi-label DNS origins over HTTPS. Userinfo, IP literals,
paths, queries, fragments, percent encoding, whitespace, and malformed or
zero ports are rejected. Port 443 and a single trailing slash normalize away;
other explicit ports remain part of the exact scope.

### Authorization order

`BrokerAuthorizer::authorize` evaluates one immutable request in this order:

1. Read trusted time from the lease manager, so identity and lease checks use
   one clock. Failure returns no authorization.
2. Derive tenant, workspace, and run only from `AuthorizationContext`; derive
   lease and sandbox only from the validated target.
3. Require the authenticated credential to be unexpired.
4. Require the manager to confirm that the exact lease is live and owned by
   that tenant, workspace, and run. Manager uncertainty fails closed.
5. Resolve the opaque credential through the tenant-scoped credential
   catalog.
6. Require the request connector to equal the connection's connector.
7. Require an exact `BrokerRule` match across tenant, workspace, run,
   credential reference, connector, action, resource, and destination.
8. Record the allow before returning `AuthorizedBrokerAction`.

An empty policy denies all. Duplicate or more than 256 rules are invalid
configuration. There are no wildcard action, resource, destination, tenant,
workspace, or run rules.

All external denials use the same `Denied` error and message. The external
audit distinguishes expired identity, inactive lease, lease dependency
failure, unavailable credential, connector mismatch, and scope denial without
recording the resource or destination. Errors and `Debug` output are redacted.

### Audit and failure behavior

Every ordinary allow or deny is sent through `BrokerAuditSink` before the
decision returns. A sink failure returns `AuditUnavailable`; an allow is never
issued, and a denial remains denied. Audit records carry the trusted subject,
opaque request ID, connector, action, decision, reason, and trusted time.
They remain outside the guest and contain no credential material, resource,
or destination.

Authorization is synchronous and performs no connector or other privileged
side effect. There is therefore no cancellable partial action at this
boundary. Retrying after audit or dependency failure is safe and may add a
second audit record with the same request ID, but cannot duplicate a provider
operation. Connector cancellation, ambiguous provider outcomes, and
side-effect idempotency belong to the execution phase.

## Evidence

`crates/tahiti-broker/tests/authorization.rs` covers:

- one exact matching test action;
- strict request serialization and rejection of identity or secret fields;
- expired identity and stale lease denial;
- cross-tenant credential denial;
- wrong-connector denial;
- action, resource, and destination scope denial;
- same-tenant cross-workspace/run confused-deputy denial;
- fail-closed audit and clock failures;
- redacted decisions, errors, subjects, policy, and authorization results;
- HTTPS origin canonicalization; and
- duplicate and oversized policy rejection.

Reproduce with:

```sh
cargo test -p tahiti-broker --all-targets --all-features
```

## Consequences

`AuthorizedBrokerAction` is an in-process decision value, not a bearer token,
and is not serializable. It carries the trusted subject, exact action scope,
and lease expiry but no provider credential. The eventual broker must execute
immediately after authorization and reauthorize on retry. Token resolution and
connector execution are #28; exact one-use approval binding is #29; immediate
revocation and outage-safe execution are #30.

Policy is in memory in this issue. Any future durable policy store must use
tenant-keyed parameterized queries and preserve exact-match semantics.
