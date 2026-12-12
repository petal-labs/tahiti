# Architecture

Tahiti is a cloud-agnostic sandbox service written in Rust. It runs untrusted AI agent code inside isolated Kata Containers VMs on Kubernetes.

## Design Principles

- **Treat the guest as hostile.** Assume untrusted code can get root inside the sandbox VM.
- **Fail closed.** Reject unknown fields, invalid inputs, missing credentials, and audit write failures.
- **Derive identity from certificates.** Never read tenant, workspace, or run IDs from request bodies.
- **Forbid `unsafe` Rust.** Every crate in the workspace sets `unsafe_code = "forbid"`.
- **Keep external contracts closed.** Every protocol type and configuration schema rejects unknown fields.

## Workspace Crates

Tahiti consists of ten focused crates:

| Crate | Purpose |
| --- | --- |
| `tahiti` | Control-plane HTTP/mTLS daemon (`tahiti --config <path>`), `tahiti doctor`, and `SIGHUP` policy reload. |
| `tahiti-protocol` | Versioned OpenAPI 3.0.3 data models (`v1.9.0`) and strict JSON codec. |
| `tahiti-auth` | Mutual TLS SPIFFE identity binding and immutable `AuthorizationContext`. |
| `tahiti-driver` | Runtime-neutral `SandboxDriver` trait (`create`, `status`, `destroy`) and test fake. |
| `tahiti-driver-k8s` | Hardened Kubernetes Agent Sandbox driver pinned to Kata Containers (`kata-qemu`). |
| `tahiti-manager` | Exclusive lease ownership, idempotent create/release, file locking, and orphan reaping. |
| `tahiti-guest-channel` | Per-lease mTLS channel, unprivileged `tahiti-guest` helper, and local egress forwarder. |
| `tahiti-egress` | Lease-authenticated, SSRF-safe outbound HTTP/HTTPS egress proxy and `tahiti-egress-probe`. |
| `tahiti-tls` | Centralized TLS 1.3-only rustls configuration, 256-bit internal cipher policy, key-exchange policy, and pinned `rcgen` key generation. |
| `tahiti-workspace` | Pluggable encrypted workspace volume ownership and attachment boundary. |

## Request Flow

```text
Agent / Orchestrator (Client with mTLS SPIFFE cert)
        │  TLS 1.3 mTLS (HTTP/1.1, Protocol v1.9.0)
        ▼
tahiti Control-Plane Daemon
  ├── Auth: verify SPIFFE URI -> immutable AuthorizationContext
  ├── Manager: lock state file, check exclusive lease & idempotency
  ├── Driver: create/reap Kata Sandbox CRD in sandbox namespace
  ├── Guest Channel: call tahiti-guest inside VM over per-lease mTLS
  └── Egress Proxy: mediate allowed outbound HTTPS from guest
        │
        ▼
Sandbox VM (Kata Containers / kata-qemu)
  ├── Runs tahiti-guest as non-root UID 65532
  ├── Executes argv directly (no shell), enforces CPU/memory/PID/time budgets
  ├── Confines file reads/writes to /workspace (no symlink or traversal escape)
  └── Sends allowed egress via 127.0.0.1:3128 -> control-plane egress proxy
```

## Core Subsystems

### Authentication and Authorization (`tahiti-auth`)

Every client connects over TLS 1.3 with a client certificate signed by `tls.client_ca`. The certificate must contain one SPIFFE URI SAN.

Tahiti maps that SPIFFE URI to an immutable `AuthorizationContext` containing `(tenant, workspace, run)`. Requests cannot override tenant, workspace, or run fields. Operator principals are separate from workload principals and cannot overlap.

### Sandbox Lifecycle and Leases (`tahiti-manager`, `tahiti-driver`, `tahiti-driver-k8s`)

`SandboxDriver` exposes only three operations: `create`, `status`, and `destroy`.

The manager enforces single-writer ownership with exclusive leases:

- Each `createSandbox` call requires an `Idempotency-Key` header and returns a `SandboxClaim` with a `lease_id`.
- Every data-plane call (`exec`, `read_file`, `list_files`, `write_file`, `create_directory`) requires the active `Tahiti-Lease-Id` header.
- Leases expire after `leases.duration_ms` unless renewed with `renewLease`.
- A single manager holds an exclusive `flock` on the state `.lock` file and checks rollback markers (`StateRolledBack`) before serving traffic.
- Background reconciliation destroys sandboxes whose leases expired or were released. A sandbox ID stays reserved until cleanup succeeds.

The Kubernetes driver creates hardened Agent Sandbox resources pinned to `RuntimeClass/kata-qemu`. Each pod runs as UID `65532`, drops all Linux capabilities, mounts a read-only root filesystem, disables service-account tokens, and schedules only on nodes labeled `tahiti.dev/network-baseline=v1`.

### Guest Channel and Helper (`tahiti-guest-channel`)

Each leased sandbox receives a unique, short-lived mutual TLS bundle mounted at startup. The unprivileged `tahiti-guest` binary serves control-plane requests over that channel:

- **Command execution (`execSandbox`):** Runs `argv` directly without a shell. Enforces timeouts, output caps, and process-tree cleanup.
- **Confined file access:** Resolves every path component inside `/workspace` with no-follow semantics to block path traversal and symlink escape.
- **Atomic file writes:** Writes to a temporary file in the target directory, checks the SHA-256 digest, and renames atomically. Writes record an audit event with a keyed HMAC path reference before touching disk.

### Network Isolation and Egress Proxy (`tahiti-egress`)

Sandbox nodes run a host-level `nftables` deny-all ruleset that does not rely on the CNI plugin. By default, a sandbox cannot send any outbound packet.

When an identity binding includes `egress` allow rules and the sandbox requests scope `network.egress`:

1. `tahiti-guest` starts a local HTTP `CONNECT` forwarder on `127.0.0.1:3128`.
2. The forwarder connects over per-lease mutual TLS to the in-process `tahiti-egress` proxy on the control plane.
3. The proxy checks the live lease, resolves DNS on the proxy side, blocks all private/link-local/metadata/IP-literal targets, re-checks redirects, and enforces request, byte, and tunnel quotas.

### Namespace Admission (`deploy/service/admission.yaml`)

Kubernetes `ValidatingAdmissionPolicy` rules restrict what the `tahiti` service account can create in the sandbox namespace. Even if the control plane is compromised, admission allows only:

- Hardened, Kata-pinned `Sandbox` resources created by Tahiti.
- The read-only helper checksum verification `Job`.
- The three exact Tahiti `NetworkPolicy` objects.

### Protocol and Clients (`tahiti-protocol`, `protocol/`)

The HTTP contract lives in [`protocol/openapi.yaml`](../protocol/openapi.yaml) and golden test fixtures in [`protocol/fixtures/`](../protocol/fixtures/).

- Current version: **`v1.9.0`**.
- Clients send `Tahiti-Protocol-Version: 1.9`. The server negotiates the lower minor version and fails closed on major mismatch (`426 Upgrade Required`).
- From `v1.9.0`, `POST /v1/exec` waits for command completion and returns `200 OK` with a bounded `ExecResult` (`stdout` and `stderr` capped at 16,384 raw bytes each, exit code or signal, termination kind, truncation flags, and duration). Clients negotiating `1.6`–`1.8` continue to receive `202 Accepted` with an empty body.

Official clients live in separate repositories and run the shared golden HTTP conformance suite:

- `petal-labs/tahiti-client-rust`
- `petal-labs/tahiti-client-go` (includes PetalFlow integration)
- `petal-labs/tahiti-client-ts`
- `petal-labs/tahiti-client-python`
