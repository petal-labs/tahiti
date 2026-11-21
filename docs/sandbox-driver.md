# Sandbox driver lifecycle boundary

`tahiti-driver` defines the runtime-neutral Phase 1 lifecycle boundary. The
object-safe `SandboxDriver` trait exposes exactly three asynchronous operations:
`create`, `status`, and `destroy`. It accepts and returns versioned types rather
than Kubernetes resources, so callers cannot inject runtime-specific models.
Each operation also receives a validated `AuthorizationContext`; ownership is
never accepted from the protocol body.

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
- Status and destruction are scoped to the authenticated tenant, workspace, and
  run. Ownership mismatches return the same not-found error as absent resources.
- Driver lookup is explicit. Invalid and unconfigured names fail closed; there
  is no default or runtime fallback.
- `LeasedSandboxDriver` creates resources carrying the manager lease identity.
  `ReconcileDriver` observes an immutable resource UID and reaps only after
  revalidating the complete tenant/workspace/run/sandbox/lease binding.

The deterministic fake begins at `pending`, permits controlled transitions to
`ready` or `failed`, and preserves terminal observations. It exists for manager
and driver contract tests; it does not provision a workload.

## Kubernetes implementation

`tahiti-driver-k8s` implements the boundary with the pinned Agent Sandbox
`agents.x-k8s.io/v1beta1` resource. It builds the Pod template internally and
does not accept arbitrary Kubernetes objects. The production RuntimeClass is
fixed to `kata-qemu`; there is no configuration path or automatic fallback to
another runtime.

The template disables service-account token mounting, host namespaces,
privilege escalation, and Linux capabilities. Its volumes are exactly a
bounded `emptyDir` at `/tmp` and a `/workspace` that is either a bounded
`emptyDir` or the one workspace claim the control plane attached to the
lease (ADR-057). It applies tenant/workspace/run ownership labels to both Sandbox and Pod,
and rejects observations whose isolation fields have drifted. Destroy first
checks those ownership labels and then deletes one deterministic resource name,
never a caller-supplied selector.

Leased creation adds a bounded lease label. Reconciliation recomputes the
deterministic resource name from trusted manager state, checks every ownership
label, compares the current UID with the prior observation, and uses that UID as
a Kubernetes deletion precondition. Missing resources are idempotent success;
label drift and replaced resources fail closed.

Agent Sandbox `Ready` conditions map to the stable protocol states. Stale or
transient conditions remain `pending`; terminal Pod/configuration failures map
to `failed`; successful termination, expiry, suspension, and deletion map to
`stopped`.

## Verification

```sh
./tests/sandbox_driver_contract.sh
cargo test -p tahiti-driver-k8s --all-targets
cargo test -p tahiti-driver --all-targets
```

ADR-002 governs the standalone service boundary, and ADR-005 governs runtime
selection. A concrete driver must keep Kubernetes types behind this trait and
must not weaken the fail-closed Kata production default.
