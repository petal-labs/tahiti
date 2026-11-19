# ADR-038: Versioned Go and Rust protocol clients

- Status: Accepted
- Date: 2026-11-18

## Context

PetalFlow and Tahiti's operational tooling call the public control protocol
(ADR-009) from Go and Rust. Until now the repository published only the
contract (`protocol/openapi.yaml`), closed Rust models (`tahiti-protocol`),
and a generated Go model fixture. Each caller would have written its own HTTP
handling, so each could differ in how it negotiates versions, bounds and
decodes responses, maps errors, and handles identity. A client that accepts
a malformed or oversized response, follows a redirect, or lets a caller add
an identity header weakens the boundary ADR-009 defines.

## Decision

### Two clients, one behavior

- **Rust:** the `tahiti-client` crate is hand-written over the
  `tahiti-protocol` models, as ADR-009 requires for Rust validation.
- **Go:** `protocol/go/client` wraps a client that oapi-codegen v2.8.1
  generates from the contract into `client/internal/api`. CI regenerates it
  and rejects drift. The wrapper adds what generation does not provide, and
  callers cannot reach the generated client or its request editors.
- Both clients expose the published operations and nothing else; ADR-039
  adds `releaseSandbox`. Since protocol 1.6 (ADR-041), `createSandbox`
  returns a `SandboxClaim` with its lease, and every data-plane call takes
  the lease ID it acts under. An invalid lease ID is refused before sending,
  and a data-plane answer negotiated below 1.6 is `incompatible_version`. A test in each language compares the client's
  operations with every `operationId` in `openapi.yaml`, so a new or renamed
  operation fails both suites.

### Shared golden exchanges

`protocol/fixtures/http/*.json` holds complete HTTP exchanges. Each one names
an operation and its input, the exact request the client must send (method,
path, headers, body, or nothing at all), the server's reply, and the result
or stable error. Both test suites replay every exchange against a local TLS
server and assert the same outcome. The exchanges cover every operation's
success path, version negotiation, malformed and oversized responses, error
envelopes, and requests that must never be sent.

### Transport

- **HTTPS only.** The base URL must be an `https://host[:port]` origin with no
  credentials, path, or query.
- **TLS 1.3 and HTTP/1.1.** ALPN is fixed to `http/1.1`.
- **Explicit trust.** The caller supplies the trusted roots; the Rust client
  has no platform trust store.
- **Optional mutual TLS.** The caller can supply a client identity.
- **One connection per call,** with no keep-alive.
- **No redirects, proxies, or compression.** The Go client ignores proxy
  environment variables and disables transparent decompression, so the size
  limit applies to the bytes on the wire.

### Identity

No call takes a tenant, workspace, run, or principal, and the request models
have no such fields. Every operation's input decodes through a closed model,
so an exchange that adds `tenant_id` or `workspace_id` never sends a request.
The suites also fail if a client sends any header outside a fixed allowlist
(`Host`, `Connection`, `Content-Type`, `Content-Length`,
`Tahiti-Protocol-Version`, `Idempotency-Key`, `Tahiti-File-Write`), or a body
key that names an identity. The server derives identity from the mutual-TLS
certificate.

### Validation before sending

A request that breaks a stable limit fails with `invalid_request` and is
never sent. The limits cover:
- identifiers, scopes, paths, and timeouts;
- message size;
- a request model for another major version;
- the 1–128 character idempotency key;
- a write whose content does not match its declared size and SHA-256.

The Go wrapper ports the `tahiti-protocol` rules, and the golden exchanges
keep the two implementations equal.

### Responses

- **Size.** A body over 65,536 bytes fails with `response_too_large`.
- **Status.** Only the documented success status (200, or 202 for exec) is
  accepted, and an empty 202 is required.
- **Version.** A success response must carry `Tahiti-Protocol-Version` with
  the client's major and at most its minor. A different major, or a 426
  status, is `incompatible_version`.
- **Shape.** A JSON body must be labelled `application/json` and hold exactly
  one value. That value must decode into the closed model and pass its
  semantic validation; a listing, for example, must be sorted.
- **Go decoding.** Go's `encoding/json` accepts duplicate keys, keys in
  another case, and missing or null required fields. The Go wrapper rejects
  all of these so that it matches the Rust models.
- **Errors.** A 4xx or 5xx response must carry a valid error envelope and
  maps to a `server` error with its status and stable code. Anything else is
  `malformed_response`.

### Stable errors

Both clients classify failures with the same names:
- `invalid_request`
- `transport`
- `timeout`
- `incompatible_version`
- `malformed_response`
- `response_too_large`
- `server`
- `cancelled` (Go only)

An error carries only its kind and, for `server`, the status and code. It
never carries request or response content, server messages, URLs, or
transport error text, so a hostile response cannot inject into logs.

### Cancellation, streaming, and idempotency

- **Cancellation.** ADR-009 makes every operation unary and cancels through
  the HTTP request. In Rust, dropping a call's future closes its connection;
  the connection is driven inside the call rather than in a background task,
  so nothing outlives the caller. In Go, cancelling the context closes it.
  Both clients also enforce a per-call deadline (default 30 seconds).
- **Streaming.** Neither client streams, because ADR-009 defers streaming
  exec to a later ADR.
- **Idempotency.** Only sandbox creation takes an idempotency key, as the
  contract requires.

## Consequences

PetalFlow gets one supported way to call Tahiti from each language, and the
golden exchanges make version, size, error, and identity behavior a tested
contract rather than a convention.

One connection per call costs a TLS handshake each time. That is acceptable
for control-plane traffic; pooling can come later without changing the API.

Two rule sets must stay equal: the Rust models and the Go port. A rule
change needs a golden exchange that proves both clients enforce it. A new
operation needs a contract change, an implementation in both clients, and a
golden success exchange.
