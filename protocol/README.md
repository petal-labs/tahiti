# Tahiti protocol 1.4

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

Clients send `Tahiti-Protocol-Version: <major>.<minor>`. A server accepts the
current major and selects the lower supported minor. A different major fails
with HTTP 426 and an `incompatible_version` error envelope.

Regenerate and test the Go interoperability fixture with the pinned Go version:

```sh
cd protocol/go
go generate ./...
git diff --exit-code -- model.gen.go
go test ./...
```

Run the Rust contract tests from the repository root:

```sh
cargo test -p tahiti-protocol --test protocol_contract
```

