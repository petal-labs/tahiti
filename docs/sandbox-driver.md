# Sandbox driver lifecycle boundary

`tahiti-driver` defines the runtime-neutral Phase 1 lifecycle boundary. The
object-safe `SandboxDriver` trait exposes exactly three asynchronous operations:
`create`, `status`, and `destroy`. It accepts and returns versioned types rather
than Kubernetes resources, so callers cannot inject runtime-specific models.

The boundary intentionally has no execution, filesystem, network, credential,
or privileged operation. Those capabilities require their own later security
boundaries and are not implied by a sandbox lifecycle handle.

## Semantics

- `create` validates `SandboxSpec`. Repeating the same specification returns the
  current observation; reusing an identifier with a different specification
  fails as a conflict.
- `status` returns a repeatable `SandboxStatus` for a validated, versioned
  `SandboxTarget`.
- `destroy` transitions an existing sandbox to `stopped`. Repeated destruction
  returns the same stopped observation.
- Cancellation is checked before state mutation and returns a sanitized,
  versioned error envelope.
- Driver lookup is explicit. Invalid and unconfigured names fail closed; there
  is no default or runtime fallback.

The deterministic fake begins at `pending`, permits controlled transitions to
`ready` or `failed`, and preserves terminal observations. It exists for manager
and driver contract tests; it does not provision a workload.

## Verification

```sh
./tests/sandbox_driver_contract.sh
cargo test -p tahiti-driver --all-targets
```

ADR-002 governs the standalone service boundary, and ADR-005 governs runtime
selection. A concrete driver must keep Kubernetes types behind this trait and
must not weaken the fail-closed Kata production default.
