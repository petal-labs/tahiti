# ADR-003: Immutable authorization context

- Status: Accepted
- Date: 2026-11-15

## Context

A verified principal is not itself permission to access a tenant workspace or
run. Accepting those values from headers, bodies, or even additional signed
claims would create confused-deputy and cross-tenant access paths.

## Decision

- Maintain a trusted, bounded mapping from verified workload principal to
  tenant, workspace, and run identity.
- Construct an immutable `AuthorizationContext` only after signature, audience,
  expiry, principal registration, and requested-workspace checks succeed.
- Keep context fields private and expose read-only accessors. Return a clone to
  handlers so middleware policy cannot be mutated through request handling.
- Carry verified credential expiry in request contexts so downstream durable
  replay boundaries can reject cached contexts after the credential expires.
  Static policy bindings do not imply an unbounded request authorization.
- Reject any tenant, workspace, or run identity header, even when it matches the
  derived value. ADR-009's closed request schemas reject body-supplied identity.
- Deny unknown principals, malformed workspace identifiers, duplicate policy
  bindings, empty policy, and workspace mismatch. Do not reveal which check
  distinguished a registered identity from an unregistered one.
- Limit one middleware policy to 10,000 principal bindings. Larger policy sets
  require an explicitly designed external policy lookup.

## Consequences

Handlers receive one authoritative identity context derived from authentication
and trusted policy. Cross-workspace requests fail before handler execution.
Policy loading remains an application responsibility and must use authenticated,
integrity-protected configuration in deployment.

