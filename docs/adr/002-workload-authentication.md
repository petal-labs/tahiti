# ADR-002: Workload authentication

- Status: Accepted
- Date: 2026-11-15

## Context

Tahiti handlers need a verified workload principal without receiving raw token
material or trusting identity headers and request bodies. Invalid and expired
credentials must fail closed with stable errors that do not reveal claims,
signatures, or whether a principal is registered.

## Decision

- Authenticate version 1 workload tokens with Ed25519 and a verifier configured
  from a runtime-supplied public key. No private key or credential is stored in
  the repository or verifier.
- Use the bounded wire form `v1.<base64url-json>.<base64url-signature>`. Reject
  authorization values over 4,096 bytes and decoded claims over 2,048 bytes.
- Verify the signature strictly before deserializing claims. The closed claim
  schema contains only `principal`, `expires_at_unix_seconds`, and the fixed
  `tahiti-control` audience.
- Require a SPIFFE-form principal, the expected audience, and an expiry strictly
  later than the caller-supplied trusted clock value.
- Return stable missing, invalid, and expired codes in ADR-009's versioned error
  envelope. Collapse malformed tokens, bad signatures, bad audiences, malformed
  principals, and unknown principals into non-sensitive errors where distinction
  would aid probing.
- Emit no token or claim logs or traces at this boundary. Redact identity-bearing
  policy and context values from debug formatting.

## Consequences

Only the holder of the corresponding signing key can produce an accepted
principal assertion, while Tahiti services need only the public key. Transport
TLS remains mandatory. Key discovery, rotation, revocation, and replay controls
beyond short token expiry require a later operational ADR before production
deployment.

