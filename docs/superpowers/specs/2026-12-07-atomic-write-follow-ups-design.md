# Atomic write follow-ups (#77, release blocker B6)

- Date: 2026-12-07
- Issue: [#77](https://github.com/petal-labs/tahiti/issues/77)
- Related: ADR-016 (atomic writes), ADR-014 (exec audit), ADR-043 (keyed
  references), `docs/release-blockers.md` B6, Phase 8 gate #57

## Intent

The Phase 8 release gate (#57) holds until B6 closes. B6 is three gaps
that ADR-016 left in workspace writes:

1. A helper killed mid-write leaves a visible, partial `.tahiti-write-*`
   file in the workspace.
2. A failure after publication looks like an ordinary failure, although the
   new content may already be visible.
3. Writes and directory creation produce no outcome audit. #46 requires
   audit correlation for file operations.

Closing all three removes B6 from the register, so #57 can proceed once #187
is also addressed.

## Goals

- On Linux, a helper crash at any point during streaming leaves no new
  entry in the workspace.
- A failure after the content may be visible returns a distinct, stable
  error code: `unconfirmed`.
- Every write and mkdir produces a fail-closed `started` audit record, then
  exactly one terminal record. If the `started` record can't be stored, the
  request never reaches the guest.
- Audit records never contain the path, the content, or host paths. They
  carry a keyed path reference.

## Non-goals

- Removing the brief named window on replace. See Decisions.
- A startup sweep for orphaned `.tahiti-write-*` files. Rejected in #77: it
  would delete agent files that use the prefix, and it walks the whole
  workspace.
- Auditing reads and listings. They stay unaudited, as ADR-015 decided.
- Changing what macOS does. It keeps the named temporary file.

## Anti-goals

These would make the work a failure even if the tests pass:

- Weakening any ADR-016 guarantee: confinement, no symlink following,
  atomic publication, or no partial target.
- A file path or file name appearing in any audit record, error, log, or
  `Debug` output.
- Any `unsafe` code. Only memory-safe Rust is allowed, through `rustix`.
- Reporting `unconfirmed` for a failure that left the target unchanged, or
  an ordinary code for one that may not have.

## Approaches considered (path in the audit record)

| Option | Trade-off | Outcome |
| --- | --- | --- |
| No path | Most private, but an investigator can't tell which file was touched | Not chosen |
| **Keyed path reference** | Correlates writes to the same file, and a holder of the key can test a suspected path. Names never enter the log. | **Chosen by the maintainer** |
| Full path | Best for forensics, but puts tenant file names (possibly sensitive) into the audit store | Not chosen |

### Key source for the reference

| Option | Trade-off | Outcome |
| --- | --- | --- |
| **A. Reuse the ADR-043 deployment reference key** through `Pseudonymizer`, with a new `ReferenceKind::Path` | One key for telemetry and file audit, with the same tooling. Rotation breaks both, which ADR-043 already accepts. Adds a required service secret. | **Chosen by the maintainer** |
| B. A separate audit-only key | One more secret to provision and rotate, for little gain | Not chosen |
| C. Derive the key from the workspace's Key Vault key | No new secret, but a per-write Key Vault dependency. Volume destruction makes audit paths impossible to check. | Dropped |

## Design

### 1. Crash-safe temporary files (guest helper, `files.rs`)

On Linux:

- **Create the temporary file without a name.** `begin_write` opens it with
  `openat(directory, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0o600)` instead
  of the named `.tahiti-write-<random>`.
  - Do not pass `O_EXCL`, which would forbid linking it later.
  - Content streams into that handle as today. A crash before publication
    leaves no directory entry, and the kernel frees the inode.
- **Publish a create** (`overwrite: false`):
  - `linkat(AT_FDCWD, "/proc/self/fd/<n>", directory, name,
    AT_SYMLINK_FOLLOW)`. This needs no privilege, and `EEXIST` still maps to
    `already_exists`.
  - There is no temporary name to unlink.
- **Publish a replace** (`overwrite: true`):
  - Link the anonymous file to a fresh random `.tahiti-write-<random>` name
    through the same `/proc/self/fd` path, then `renameat` it over the
    target.
  - The named window is now only between those two calls, not the whole
    stream. A crash inside it can still leave a named, but complete and
    fsynced, temporary file. This is documented.
- **Fallback.** If `O_TMPFILE` fails with `EOPNOTSUPP` or `EISDIR` (the
  filesystem doesn't support it) or `/proc/self/fd` is unavailable, use
  today's named temporary file.
  - **Builder's call:** whether this fallback happens per write or is
    detected once at startup. Record the choice and the reason.
  - Production (Kata on Azure Disk ext4) supports it. `RT-RUNTIME-001`
    already refuses gVisor (`runsc`).
- **macOS:** unchanged, behind `cfg`.

Unchanged: `check_target`, the checksum, the size check, fsync of the file
before publication, the `ENOSPC`/`EDQUOT`/`EFBIG` handling, and the
`Drop` cleanup of any named temporary file.

### 2. The `unconfirmed` error (protocol 1.8)

A new `FileError::Unconfirmed` maps to the stable code `unconfirmed`, with a
fixed message that has no path. It is returned for every failure at or
after the step that makes the new content visible:

- the unlink of a named temporary file after a create link, which exists
  only on the fallback path;
- the fsync of the parent directory;
- the post-publish identity check.

A failure before publication keeps its current code.

Protocol and clients:

- Bump the protocol to **1.8**, compatible with 1.7 clients:
  - add `unconfirmed` to the file-write error codes in
    `protocol/openapi.yaml`;
  - update the Rust protocol crate and the generated Go client;
  - add a shared golden exchange (`protocol/fixtures`);
  - add a `tahiti-guest-channel` wire mapping.
- Follow the pattern of the 1.4 to 1.7 bumps, including the version
  constants and the compatibility notes in `docs/compatibility.md`.
- The service maps the guest's `unconfirmed` to the HTTP response that the
  1.8 schema defines.
  - **Builder's call:** the status code, after checking how existing
    storage failures map in `guest_error`. Never `2xx`.
- `docs/guest-channel.md` and the operator docs say what callers must do.
  Treat the write as failed but possibly visible, and re-read or re-write
  with `overwrite: true` to converge. Retrying a failed fsync does not prove
  durability.

**Injected-failure test.** The guest needs a test-only way to fail the
directory fsync and the identity check after publication. It must be
compiled only under `cfg(test)` or a test feature, never in release builds,
and must not be an environment variable a guest could set. The tests
assert:
- the code is `unconfirmed`;
- the new content is visible;
- no temporary entry remains.

### 3. File operation audit (manager side, `client.rs` and the service)

Follow ADR-014's `ExecAuditSink` exactly:

- **New types in `tahiti-guest-channel/src/audit.rs`:**
  - `FileAuditSink` trait, with `MemoryFileAuditSink` and
    `FileFileAuditSink`. Name it sensibly; the production adapter is the
    append-only JSONL file, like exec, with the same 4 KiB per-event cap and
    owner-only mode.
  - `FileAuditEvent`, which uses `deny_unknown_fields` and a redacted
    `Debug`.
- **`FileAuditEvent` fields:**
  - `sandbox_id`, `lease_id`;
  - `operation`: `write` or `mkdir`;
  - `outcome`: `started`, `written`, `created`, `already_present` (mkdir
    with `parents` that found an existing directory), `rejected`,
    `unconfirmed`, or `failed`;
  - `error_code`: the stable code, when not successful;
  - `path_ref`;
  - `size` and `sha256`, for writes: the declared values on `started`, the
    confirmed values on success;
  - `overwrite` or `parents`;
  - `recorded_at_unix_ms`.
- **`FileSession` gains `audit: &dyn FileAuditSink` and
  `pseudonyms: &Pseudonymizer`.**
- **Order in `write_file` and `create_directory`:**
  1. authorize;
  2. record `started`, and on failure return the audit-unavailable error
     without dialing;
  3. perform the operation;
  4. record exactly one terminal outcome.
- **When the terminal record fails to store:**
  - after success, return the same error the exec path returns in that case;
  - after a failure, keep the original error.

  Check `client.rs` for the exec precedent and match it exactly.
- **A connection lost after the content was fully sent but before a reply**
  is terminal `unconfirmed`, because the guest may have published.
  - Lost before the stream completed: `failed`.

**Path reference.**
- Add `ReferenceKind::Path` (`"path"`) to `tahiti-telemetry`.
- `path_ref = pseudonyms.reference(Path, <workspace binding>, <request path
  as validated>)`.
  - Scope it by the same workspace binding that artifact references use
    (ADR-043), so the same path in two tenants never matches.
  - **Builder's call:** derive the binding the same way
    `tahiti-artifacts` does from the authorization context. Do not invent a
    new derivation.
- Rust only. The shared cross-language vectors gain a `path` vector only if
  the Go side needs it. It doesn't today.
- ADR-043's kind table gets the new row.

**Service wiring (`crates/tahiti`):**
- `ServiceParts` gains `file_audit: Arc<dyn FileAuditSink>` and the
  `Pseudonymizer`.
- **Startup:**
  - uses `FileFileAuditSink` at a new `audit.files` path, next to
    `audit.exec`;
  - reads the reference key from a new required mounted secret file;
  - refuses to start if the key is missing or shorter than 32 bytes.
- **Config and deploy:**
  - the new config fields, in `config.rs` and `docs/configuration.md`;
  - the secret mount in `deploy/service/tahiti.yaml` and
    `install-service.sh`;
  - the provisioning step in `docs/install.md`. Operators already provision
    this key for the brokers (ADR-043), so the docs say to reuse the same
    key.
- The existing `ControlOperation::WriteFile` and `CreateDirectory` control
  records stay. The new records add the outcome.

### Docs

- ADR-016: add an amendment section covering anonymous temporary files,
  `unconfirmed`, and audit. Update Consequences.
- ADR-043: add the `path` reference kind.
- `docs/guest-channel.md`, `docs/compatibility.md` (1.8),
  `docs/configuration.md`, `docs/install.md`, `docs/operations.md`: the
  audit file and how to check a suspected path.
- `docs/release-blockers.md`:
  - move B6 to "Closed for Phase 8";
  - also correct B7 (#108, already closed) and record the residual-risk
    acceptance of #195 as an `R` row: owner is the project maintainer,
    accepted for #57;
  - mark R1 as accepted by the maintainer for a later phase.
- `docs/release-checklist.md`: clear B6 from ADR-016's open gaps and B7
  from ADR-032's.

## Tests (written first, each failing before its change)

| Acceptance criterion | Test |
| --- | --- |
| No partial file after a crash (Linux) | Extend `guest_writes.rs` or `guest_binary.rs`: start a large write, SIGKILL the helper process mid-stream, then list the parent directory with no helper running. It contains no new entry, and the target is unchanged. Linux-only and gated like the existing Phase 2 tests. |
| Anonymous file used on Linux | A unit test that during streaming the parent contains no `.tahiti-write-*` entry. |
| Fallback path | A test forcing the named fallback, with the full existing ADR-016 suite still passing on it. |
| `unconfirmed` code | Injected directory-fsync failure and identity-check failure, each returning `unconfirmed` with the content visible. A pre-publication failure (checksum) still returns `checksum_mismatch`. |
| Protocol 1.8 | The golden exchange for `unconfirmed`, passing in both Rust and Go clients (`Protocol interoperability` job). `tests/protocol_schema_contract.sh` updated. |
| Audit before effect | A failing `FileAuditSink` on `started` means the guest receives no request, and the target is unchanged. |
| Exactly one terminal record | For each outcome (written, created, already_present, rejected, unconfirmed, failed), the sink holds exactly `[started, terminal]`. |
| No path leakage | Records, their JSON, and `Debug` contain neither the path nor any component of it. The `path_ref` is stable for the same path and binding, and differs across bindings. |
| Startup refuses a bad key | The service refuses to start with a missing or short reference key. |

The existing Phase 2 gate (`scripts/verify-phase2-gate.sh`) and its contract
should gain the new exact-named tests, so that renaming one fails the gate.

## Constraints

- Memory-safe Rust only, with `cargo` checks from `README.md`: format,
  clippy, tests, the contract scripts, `check-unsafe.sh`, and
  `cargo deny`.
- No new dependency is expected (`rustix` already has `fs`, and
  `tahiti-telemetry` already has `hmac`). If one is needed, it passes
  `deny.toml`.
- Errors and audit records never leak host or workspace paths.

## Left to the builder

These are marked above:
- whether the fallback is detected per write or at startup;
- the HTTP status for `unconfirmed`;
- the exact name of the file audit sink types;
- the derivation of the workspace binding, which must reuse the artifact
  one;
- the error returned when a terminal audit record fails, which must match
  exec.
