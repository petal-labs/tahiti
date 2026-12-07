# Authenticated guest channel

The `tahiti-guest-channel` crate connects the manager to the helper running in
each sandbox. ADR-012 records the channel design, ADR-013 the exec design, and
ADR-014 process-tree cancellation and budgets, ADR-015 confined workspace
reads, and ADR-016 atomic workspace writes.

## Credentials and lifetime

`GuestCredentialIssuer::issue` checks that the caller's authorization is live
and that it owns the requested active lease. It then returns a matched pair:

- a `GuestBundle` for delivery to that guest, and
- a `ManagerCredential` kept in manager memory.

Both certificates name only the guest binding, a hash of tenant, workspace,
run, sandbox, and lease. They expire at the earliest of the lease expiry, the
authorization expiry, and 15 minutes (`MAX_CREDENTIAL_LIFETIME_MS`).

To rotate, renew the lease, call `issue` again, and deliver the new bundle. A
running guest applies it with `GuestServer::rotate`. The `tahiti-guest` binary
re-reads its bundle file every 30 seconds. A replacement for a different
binding is rejected, and an invalid or unreadable replacement leaves the
current bundle in place. A bundle that is not rotated before expiry fails
closed: the guest stops answering, and the manager gets `unauthenticated`.
Restarting the manager discards the issuing authority. Every guest then needs
a newly issued bundle.

## Health checks

`GuestChannelClient::health_check` takes the authorization context, lease
target, credential, and guest address. It returns these stable errors:

| Code | Meaning |
| --- | --- |
| `forbidden` | The lease is stale, released, or owned by someone else, or the credential belongs to another lease or sandbox. |
| `expired` | The manager credential or the authorization has expired. |
| `unauthenticated` | Mutual TLS or the guest's binding check failed. This covers another sandbox, a stale guest certificate, a mismatched lease, and a foreign authority. |
| `unavailable` | The connection failed or the 5-second deadline passed. |
| `invalid_response` | The guest's reply did not match the closed schema. |

Errors carry no identifiers, certificate material, or addresses.

## Executing commands

`GuestChannelClient::exec` runs a validated protocol `ExecRequest` in the guest
bound to the lease. It takes an `ExecSession` (manager, authorization, lease
target, credential, guest address, and `ExecAuditSink`) and a cancel future. It passes each output chunk to a callback as it arrives and
returns the terminal status. The request must:

- name an absolute program as `argv[0]` (there is no shell and no `PATH`
  search);
- target the lease's `sandbox_id`;
- declare the `process.exec` scope (`EXEC_SCOPE`).

The guest checks `cwd` against its canonical workspace root and starts the
child with only `PATH` and `HOME` set and stdin closed. Output is limited to
1 MiB of combined stdout and stderr (`MAX_OUTPUT_BYTES`). The request's
`timeout_ms` is the deadline.

| Result | Meaning |
| --- | --- |
| `Exited { code }` / `Signaled { signal }` | The command finished on its own. |
| `TimedOut` | The deadline (capped at the guest bundle expiry) passed; the process tree was killed. |
| `OutputLimitExceeded` | The output budget was delivered exactly; the process tree was killed. |
| `Cancelled` | The cancel future completed or the lease ended; the guest confirmed the process tree was killed. |
| `invalid_request` error | Malformed argv, cwd, or limits, or a relative program path. |
| `forbidden` error | No exec scope, another sandbox, or an inactive or foreign lease. |
| `rejected` error | The guest refused the request: cwd outside the workspace or missing, a program that cannot start, or a guest without a workspace. |

| `audit` error | The `started` event could not be recorded (the command did not run), or the terminal event could not be recorded. |

Each command runs under a per-command shim (the `tahiti-guest` binary itself).
The shim applies `ExecLimits` (default 512 processes and 1 GiB files) and, on
every termination path, kills every remaining descendant, including `setsid`
and double-fork escapees on Linux. Pod CPU, memory, and storage limits remain
authoritative. Audit events record the outcome, the cancel reason, and the
output byte count, but never argv or output.

## Reading and listing files

`GuestChannelClient::read_file` and `list_files` take a `FileSession` (manager,
authorization, lease target, credential, and guest address) and a protocol
`FileReadRequest` or `FileListRequest`. A request must declare the `fs.read`
scope (`FS_READ_SCOPE`) and target the lease's sandbox.

- A read returns at most 32,768 bytes per call; use `offset` to read larger
  files in pages.
- A listing returns at most 1,000 entries sorted by name, with `omitted`
  counting the rest.
- The guest resolves every path component beneath its workspace handle without
  following symlinks. It refuses symlinks, files with more than one hard link,
  and FIFOs, sockets, and devices with `unsupported_file_type`.
- Other errors are `invalid_request`, `not_found`, `not_a_directory`,
  `is_a_directory`, and `rejected`. None of them contains a path.

## Writing files and creating directories

`GuestChannelClient::write_file` takes a `FileSession`, a `FileAudit`, a
protocol `FileWriteRequest`, and the content. `create_directory` takes a
`FileSession`, a `FileAudit`, and a `DirectoryCreateRequest`. Both require the `fs.write` scope (`FS_WRITE_SCOPE`)
and the lease's sandbox; `fs.read` alone cannot write.

- A write carries at most 16 MiB. The request declares the content's `size`
  and lowercase hex `sha256`; the client refuses content that does not match,
  and the guest checks again before committing.
- The parent directory must already exist; create it first with
  `create_directory` and `parents: true` if needed.
- Without `overwrite`, an existing entry fails with `already_exists`, and of
  several concurrent creates of one name exactly one succeeds. With
  `overwrite`, an existing regular file is atomically replaced. Directories
  (`is_a_directory`), symlinks, and special files (`unsupported_file_type`)
  are never replaced. Replacing a hard-linked name changes only that name.
- Success means the content and its directory entry were fsynced. On an
  error before publication, including `checksum_mismatch`, `quota_exceeded`,
  a connection dropped during the upload, or the 60-second `WRITE_TIMEOUT`,
  the target keeps its previous content or stays absent, and nothing is left
  beside it.
- `unconfirmed` means the write failed after its new content may have become
  visible: the parent directory's fsync or the identity check failed, or the
  upload or its reply failed after the final chunk was handed to the
  connection. Treat the write as failed
  but possibly visible, and converge by reading the file or writing it again
  with `overwrite`. Retrying an fsync does not prove durability.
- `create_directory` without `parents` fails with `already_exists` for any
  existing entry. With `parents`, it creates missing parents and returns
  `created: false` for an existing directory.

Every write and directory creation is audited through the `FileAudit`'s
`FileAuditSink`. A `started` record is stored before the guest is contacted,
and if it cannot be, nothing is sent and the call fails with `audit`. Exactly
one terminal record follows: `written`, `created`, `already_present`,
`rejected`, `unconfirmed`, or `failed`. If it cannot be stored after a
success, the call fails with `audit`, as for exec. After a failure the call
keeps its own error, so `unconfirmed` and the refusal codes always reach the
caller. Records carry
the declared size and SHA-256 and `path_ref`, a keyed reference to the path
scoped by the workspace binding (ADR-043). They never carry the path or the
content. `JsonlFileAuditSink` appends them to an owner-only file.

The workspace budget comes from the pod's `workspace` emptyDir `sizeLimit`
(1 GiB) and node storage, not from the helper. On Linux a write streams into
an anonymous file, so a helper killed during a write leaves nothing in the
workspace. A replace gives that file a `.tahiti-write-*` name only for the
instant before its rename, so a kill exactly then can leave one complete,
fsynced temporary file beside an intact target. Elsewhere, a killed write can
leave a partial `.tahiti-write-*` file.

## Running the guest helper

```
tahiti-guest --bundle /path/to/bundle.json --workspace /workspace --listen 0.0.0.0:7443
```

The helper must run as a non-root user. It exits without serving if any of
these is true:

- the effective uid is 0;
- a Kubernetes service-account token is mounted;
- a `TAHITI_*` or cloud credential or metadata environment variable is set;
- the bundle file is group- or world-accessible;
- the bundle is larger than 16 KiB, fails schema validation, or has expired;
- the workspace does not resolve to a directory.

Startup failures print one sanitized line to stderr. The helper writes no
other logs.
