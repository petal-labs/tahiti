# Tahiti protocol 1.8

The public schema is [`openapi.yaml`](openapi.yaml). JSON request bodies are
limited to 65,536 bytes and use closed object schemas. Tenant identity is never
part of a request model; the service derives it from authenticated transport
context.

Sandbox creation requires an `Idempotency-Key` header containing 1–128 ASCII
letters, digits, dots, underscores, or hyphens. The manager scopes the key with
authenticated tenant and workspace identity rather than request data.

Version 1.2 adds an optional, workspace-relative `cwd` to `ExecRequest`. It
contains only normal path components; absolute paths, `.`, `..`, and empty
components are rejected (ADR-013).

Version 1.3 adds bounded workspace file reads and listings (`FileReadRequest`,
`FileListRequest`, `FileReadResult`, `FileListing`), gated by the `fs.read`
scope. Reads return at most 32,768 bytes per call and page with `offset`;
listings return at most 1,000 entries sorted by name (ADR-015).

Version 1.4 adds atomic workspace file writes and directory creation
(`FileWriteRequest`, `FileWriteResult`, `DirectoryCreateRequest`,
`DirectoryCreateResult`), gated by the `fs.write` scope. A write carries at
most 16 MiB with its declared size and lowercase hex SHA-256; it replaces an
existing regular file only when `overwrite` is true. On `/v1/files/write` the
request travels as JSON in the `Tahiti-File-Write` header and the body is the
raw content (ADR-016).

Version 1.5 adds `releaseSandbox` (`POST /v1/sandboxes/{sandbox_id}/release`).
It names the claim by the `Idempotency-Key` used to acquire it, has no body,
and is idempotent: a claim that is already released, has expired, or never
existed reports `stopped`. PetalFlow's lifecycle guard relies on this to
release on every terminal path and after a crash (ADR-039).

Version 1.6 fences the data plane by lease. `createSandbox` returns a
`SandboxClaim`: the sandbox status plus its `lease_id` and expiry. A replay of
the same `Idempotency-Key` returns the same lease, even after it was released
or expired. `execSandbox`, `readFile`, `listFiles`, `writeFile`, and
`createDirectory` require a `Tahiti-Lease-Id` header naming that lease. A
lease that is released, expired, superseded, or another workload's fails with
HTTP 409 and `stale_lease`, and nothing is done. The lease is authorization
only and never reaches the guest. A 1.6 server refuses data-plane operations
negotiated below 1.6, and both clients treat a data-plane answer negotiated
below 1.6 as `incompatible_version`, because that server did not check the
lease (ADR-041).

Version 1.7 adds `renewLease` (`POST /v1/leases/{lease_id}/renew`). Its body
names the lease's sandbox and no duration: the server extends the lease by
its configured lease duration, measured from now, and returns the `Lease`. A
lease that is released, expired, superseded, or another workload's fails with
HTTP 409 and `stale_lease`, and nothing changes. `getLease` reports the
caller's own lease that is no longer active the same way. Both clients treat
a renewal answer negotiated below 1.7 as `incompatible_version` (ADR-041).

Version 1.8 adds the error code `unconfirmed`, with HTTP 500, for
`writeFile`. It means the write failed after its new content may have become
visible, so the content is not confirmed durable. A failure before
publication keeps its own code and leaves the target unchanged. Treat an
unconfirmed write as failed but possibly visible, and converge by reading
the file or writing it again with `overwrite`. Retrying an fsync does not
prove durability. A caller negotiated below 1.8 gets `internal` instead,
because a 1.7 client treats an unknown code as a malformed response
(ADR-016).

Clients send `Tahiti-Protocol-Version: <major>.<minor>`. A server accepts the
current major and selects the lower supported minor. A different major fails
with HTTP 426 and an `incompatible_version` error envelope.

## Clients

Use the versioned clients rather than hand-written HTTP (ADR-038):
- **Rust:** the `tahiti-client` crate.
- **Go:** `github.com/petal-labs/tahiti/protocol/go/client`, which wraps the
  oapi-codegen client generated into `client/internal/api`.

Both clients follow the same rules:
- they speak HTTPS only, over TLS 1.3, with optional mutual TLS;
- they validate every request before sending it;
- they accept only a response that matches the contract;
- they report failures with the same stable error kinds.

No call takes a tenant or workspace: the server derives identity from the
client certificate. `fixtures/http/` holds the golden HTTP exchanges that
both clients must pass.

Regenerate and test the Go models, the Go client, and its conformance suite
with the pinned Go version:

```sh
cd protocol/go
go generate ./...
git diff --exit-code -- model.gen.go client/internal/api/api.gen.go
go test ./...
```

Run the Rust contract tests from the repository root:

```sh
cargo test -p tahiti-protocol --test protocol_contract
cargo test -p tahiti-client --test conformance
```

