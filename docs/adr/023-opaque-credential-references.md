# ADR-023: Opaque credential references and metadata boundary

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-007 prohibits direct provider keys and guest-visible long-lived tokens.
An agent still needs to select a connection approved by its tenant, and later
broker phases need a typed input for authorization and token resolution. A
human-readable provider name is ambiguous and guessable, while accepting
provider credentials in the request would put reusable material into guest
memory, tool results, errors, logs, traces, and workspace artifacts.

The reference and metadata boundary must therefore exist before the trusted
broker does. This issue does not resolve or use credential material.

## Decision

The `tahiti-credentials` crate defines the boundary:

- A `CredentialReference` is exactly `conn_` followed by 32 lowercase
  hexadecimal characters. It is an opaque 128-bit identifier; provider,
  account, tenant, and authorization data are not encoded in it.
- A strict `CredentialLookupRequest` accepts only `credential_id`. Unknown
  JSON fields are rejected, so a caller cannot add a token or secret field to
  this schema.
- An `ApprovedCredential` binds the opaque reference to one validated tenant
  and two bounded, non-secret metadata fields: `connector` and
  `display_name`. Its tenant binding is internal and is never serialized.
- `CredentialCatalog::resolve` derives the tenant from the trusted
  `AuthorizationContext`, never from the request. It returns
  `CredentialMetadata` containing only `credential_id`, `connector`, and
  `display_name`.
- Unknown and cross-tenant references return the same stable `Unavailable`
  error. Errors and every `Debug` implementation are value-free and redacted.
- Duplicate references within a tenant make catalog construction fail. The
  catalog never overwrites an existing entry.

The crate has no field, parameter, return value, environment operation,
logging call, tracing call, or guest-channel integration for credential
material. Provider token resolution and use remain inside the future trusted
broker described by #28.

## Evidence

`crates/tahiti-credentials/tests/credential_references.rs` covers:

- successful tenant-owned lookup by opaque ID and the exact metadata JSON;
- fixed-format reference validation and bounded metadata validation;
- strict rejection of a secret-bearing JSON extension;
- indistinguishable unknown and cross-tenant denials;
- redacted debug and error surfaces;
- absence of token or secret fields in serialized requests and results;
- no environment mutation; and
- fail-closed duplicate catalog entries.

Reproduce with:

```sh
cargo test -p tahiti-credentials --all-targets
```

## Consequences

Opaque IDs are safe identifiers, not bearer secrets. Authorization still
must check immutable workload, workspace, run, lease, connector, action,
resource, and destination scope; that is #27. This in-memory catalog models
the API boundary only. Durable storage and any future database lookup must
preserve the tenant key and use parameterized queries. Token retrieval,
refresh, use, cancellation, and outage behavior are deliberately excluded
until the trusted broker exists.
