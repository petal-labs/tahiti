# ADR-009: Control protocol format

- Status: Accepted
- Date: 2026-11-15

## Context

Tahiti needs a versioned control protocol shared by Rust services and Go
operational tooling. The first public models cover sandbox specifications and
status, leases, execution requests, and stable errors. Untrusted requests must
reject unknown privileged or tenant-identity fields, incompatible versions,
malformed scopes, and oversized messages.

The spike compared REST with OpenAPI and gRPC with protobuf before publishing
the schema.

| Concern | REST/OpenAPI | gRPC/protobuf |
| --- | --- | --- |
| Generated Rust and Go clients | Mature generators; generated details vary by tool | Strong, consistent `protoc` ecosystem |
| Streaming and cancellation | HTTP streaming/SSE and disconnect or context cancellation | Native streaming and deadline cancellation |
| mTLS | Standard TLS termination or end-to-end TLS | First-class HTTP/2 mTLS support |
| Stable errors | Explicit HTTP status plus inspectable JSON envelope | Status codes plus versioned details messages |
| Unknown privileged fields | Closed JSON schemas and strict decoders reject them | Unknown wire fields are normally accepted or discarded |
| Operations | Works directly with proxies, curl, OpenAPI tools, and common logs | Requires HTTP/2-aware proxies and gRPC tooling |

## Decision

Use REST over TLS with OpenAPI 3.0 and bounded JSON bodies for protocol major
version 1. The decisive property is fail-closed handling of unknown fields:
protobuf's forward-compatible unknown-field behavior conflicts with the
requirement to reject an unrecognized privileged or tenant field.

Publish closed schemas with `additionalProperties: false`. Rust uses explicit
Serde models with `deny_unknown_fields`; the committed Go model fixture is
generated from the schema and consumed with `DisallowUnknownFields`. Tenant
identity comes only from authenticated transport context and does not appear in
request schemas.

Negotiate versions with the `Tahiti-Protocol-Version` request and response
header. The server accepts its current major, selects the lower supported minor,
and returns HTTP 426 with a stable `incompatible_version` envelope for a
different major. Reject bodies larger than 65,536 bytes before parsing.

Use normal HTTP request cancellation for unary operations. A later ADR must
define the framing and backpressure contract before adding a streaming exec
surface. Deployments terminate mTLS only at a trusted identity boundary and
inject authenticated tenant context outside these public models.

## Consequences

The schema and golden JSON fixtures are readable with standard operational
tools, and security-sensitive unknown fields fail closed. Go generation is
pinned and checked for drift in CI. Rust validation remains hand-written so
stable limits and sanitized errors are explicit rather than generator-specific.

If high-volume bidirectional streaming becomes the dominant interface, revisit
gRPC in a new major protocol ADR instead of weakening version 1 semantics.
