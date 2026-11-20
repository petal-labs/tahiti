# API and data contracts

Every external contract Tahiti publishes has three things:

- a version;
- a closed schema: unknown fields are rejected;
- shared test fixtures.

This page indexes them.

## Sandbox protocol

| Contract | Version | Source | Fixtures and tests |
| --- | --- | --- | --- |
| Sandbox REST protocol | 1.7.0 | `protocol/openapi.yaml`; ADR-009, ADR-038, ADR-041 | `protocol/fixtures/*.json`, `protocol/fixtures/http/`; `crates/tahiti-protocol/tests/protocol_contract.rs`; `crates/tahiti-client/tests/conformance.rs`; `protocol/go` |
| Error envelope | 1 | `ErrorEnvelope` in `crates/tahiti-protocol`; ADR-009 | `protocol/fixtures/error-envelope.json` |
| Rust client | Protocol 1.7 | `crates/tahiti-client` | `crates/tahiti-client/tests/conformance.rs` |
| Go client | Protocol 1.7 | `protocol/go/client`, generated from the OpenAPI document | `cd protocol/go && go generate ./... && go test ./...` |

The protocol operations are:

- create and query sandboxes: `/v1/sandboxes`;
- release a sandbox: `/v1/sandboxes/{sandbox_id}/release`;
- run a command: `/v1/exec`;
- read, list, and write files, and create directories: `/v1/files/*`;
- query a lease: `/v1/leases/{lease_id}`;
- renew a lease for the server's configured duration:
  `/v1/leases/{lease_id}/renew`.

Every request carries the lease it acts under. The server derives identity
from the authenticated workload, never from the request body (ADR-002,
ADR-003).

The `tahiti` service implements this protocol (ADR-047). The Rust client is
tested against it in `crates/tahiti/tests/service.rs`, and both clients also
replay the golden exchanges. Both clients also pass every operation against
a deployed service (`runtime/evidence/azure-2026-11-20-control-plane-service.json`).

## Compatibility rules

- **Minor versions are additive.** A minor version only adds optional fields,
  operations, or error codes. A client negotiates the version and rejects a
  major version it does not know.
- **Schemas are closed.** Unknown fields, trailing data, and oversized bodies
  are rejected at every boundary: protocol, guest channel, broker, memory,
  registries, and configuration.
- **Errors are stable and redacted.** Error codes are stable, and messages
  carry no identifier, payload, or secret. A redacted envelope is the only
  error surface.
- **Fixtures are shared and versioned.** A change to a contract updates its
  fixtures and the tests in both languages in the same change.

## Other versioned contracts

| Contract | Version | Source |
| --- | --- | --- |
| Authenticated guest channel frames | The negotiated sandbox protocol version | `crates/tahiti-guest-channel`; ADR-012, ADR-013 |
| Telemetry schema | v1 | `crates/tahiti-telemetry`, `integrations/petalflow/telemetry`; ADR-043; `protocol/fixtures/telemetry/references-v1.json` |
| Memory request and error envelope | 1 | `crates/tahiti-memory` (`MEMORY_ERROR_VERSION`, `MEMORY_AUDIT_VERSION`); ADR-042 |
| Namespace bindings document | 1 | `NamespaceBindings::from_json`; ADR-042 |
| Runtime audit event | 1 | `RuntimeAuditEvent`, `RUNTIME_AUDIT_VERSION`; ADR-005 |
| Admission audit and error | 1 | `crates/tahiti-supply-chain`; ADR-044 |
| Image trust policy | 1 | `TrustPolicy::from_json`; ADR-044 |
| Threat, red-team, and recovery reports and registries | 1 | `crates/tahiti-threat-harness`, `crates/tahiti-red-team`, `crates/tahiti-recovery`; ADR-011, ADR-045, ADR-046 |
| Benchmark config and report | 1 | `crates/tahiti-bench`; `docs/capacity-performance.md` |
| PetalFlow lifecycle and computer-tool nodes | Module `integrations/petalflow` | ADR-039, ADR-040, ADR-041 |
