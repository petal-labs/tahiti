# ADR-048: Azure Blob compare-and-swap state stores

- Status: Accepted
- Date: 2026-11-19

## Context

Three stores decide who may act, and each had only an in-process
implementation (release blocker B2, issues #143 and #152):

- the approval ledger's `ApprovalStateStore` (ADR-026);
- the revocation registry's `RevocationStateStore` (ADR-027);
- the PetalFlow bridge's `BindingStore` (ADR-041).

Each is a compare-and-swap: two writers must never both succeed from the
same state. A memory store gives that guarantee in one process only.
ADR-041 says workers on different hosts need a shared durable store. A
broker that runs as more than one process needs the same for approvals and
revocations: otherwise one process could consume a grant another already
consumed, or forget a revocation another recorded.

Production adapters target Azure, where the release evidence runs.

## Decision

### One blob per snapshot, written by entity tag

- `tahiti-azure` provides `BlobApprovalStateStore` and
  `BlobRevocationStateStore`. Each keeps its whole snapshot in one blob of
  an Azure Storage container.
- `compare_and_swap(expected, state)` reads the blob and its entity tag,
  compares the content with `expected`, and only then writes. The write
  carries `If-Match` on that entity tag, or `If-None-Match: *` when
  `expected` is empty. A writer that changed the blob in between moved the
  tag, so the service refuses the write with `412` or
  `409 BlobAlreadyExists`, and the swap reports `false`. Nothing is ever
  written without a precondition.
- The PetalFlow `BlobBindings` keeps one blob per run, named by the SHA-256
  of the run ID. `Create` writes with `If-None-Match: *`. `Swap` checks the
  stored revision and writes with `If-Match`. A binding whose `run_id` does
  not match its blob name is refused.
- Size bounds are the ledgers' own: `MAX_APPROVAL_STATE_BYTES` (1 MiB),
  `MAX_REVOCATION_STATE_BYTES` (128 KiB), and 256 KiB per binding. A larger
  write is refused before anything is sent; a larger read fails.

### Only a missing blob is empty state

- `404 BlobNotFound` is the only answer read as "no state yet".
- `404 ContainerNotFound` fails closed. An empty revocation state forgets
  every revocation, so a misnamed container must never look like a fresh
  one.
- Every other non-success answer fails closed. So do a missing or invalid
  entity tag, `401` or `403`, a timeout, and a TLS failure. The broker then
  refuses the grant, consumption, or revocation with `store_unavailable` or
  `revocation_unavailable`.
- After `Unavailable` or `Timeout`, a write may or may not have happened.
  The ledgers already re-read on a failed swap, so a retry sees the truth.

### Identity is Entra workload identity

- `WorkloadIdentity` reads the federated token that AKS workload identity
  projects (`AZURE_FEDERATED_TOKEN_FILE`). It exchanges that token at the
  Entra token endpoint for a Blob Storage token, using a JWT-bearer client
  assertion.
- The token file is read again on every refresh, so a rotated token is
  picked up. A token is cached until five minutes, or half its lifetime,
  before it expires. A failed refresh is never cached.
- Tenant and client IDs must be GUIDs. The token file path must be absolute
  and normal. The authority must be an HTTPS origin.
- Tokens are zeroized and never displayed: `Debug` is redacted, and no
  error carries a token, a response body, or stored state.

### Transport

- Rust uses TLS 1.3 only, trusting only the roots it is given. The
  workspace does not enable TLS 1.2 (ADR-012).
- Go uses TLS 1.3 and the system roots, unless roots are given. It follows
  no redirect, so a token is never sent to another origin.
- Neither side uses the Azure SDK. The adapters need four REST calls: two
  Blob operations and one token exchange, each on one connection with a
  bounded body and a deadline. The SDKs would add a large dependency tree
  to the integration module and to the cargo-deny review.
- The broker store traits are synchronous. Each Rust store runs its calls
  on a runtime it owns, so it is safe to call from a runtime worker as well
  as from a plain thread.

## Consequences

- Any number of brokers and PetalFlow workers, on any number of hosts, can
  share one container. Strong consistency in the primary region makes a
  write visible to the next read.
- While the store is unavailable, every tenant's broker actions are
  refused, not only one tenant's: the state is shared. `FAULT-STATE-001`
  proves that nothing is written, resolved, or dispatched during the
  outage. After recovery, exactly the committed state is seen (see
  [`recovery.md`](../recovery.md)).
- The container is a security boundary. Any party with write access can
  replace state, so access is limited to the workload identities of the
  brokers and workers. Revocation and approval state hold identifiers and
  digests only, never a secret.
- In-process fakes of the Blob service and the token endpoint
  (`tahiti-azure` feature `testing`) keep these semantics. A live run
  against a real storage account
  (`runtime/evidence/azure-2026-11-20-blob-state-stores.json`) confirmed
  the answers they model: `409 BlobAlreadyExists`, `412 ConditionNotMet`,
  `404 BlobNotFound`, `404 ContainerNotFound`, and TLS 1.3. It also found
  that an identity whose role is scoped to one container gets
  `403 AuthorizationPermissionMismatch` for any other container. That too
  fails closed.
- The workload identity token exchange is verified against the
  in-process Entra endpoint only. The evidence clusters have no AKS OIDC
  issuer.
