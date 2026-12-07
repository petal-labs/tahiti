# Atomic Write Follow-ups Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close release blocker B6 (#77). Three changes:
- crash-safe anonymous temporary files on Linux;
- a stable `unconfirmed` error in protocol 1.8;
- fail-closed outcome audit for file writes and mkdir, with keyed path
  references.

**Architecture:**
- The guest helper (`tahiti-guest-channel/src/files.rs`) streams into an
  `O_TMPFILE` inode and names it only at publication.
- Failures at or after publication become `FileError::Unconfirmed`. This
  carries through the guest channel, the service, and the public protocol as
  `unconfirmed`.
- The manager-side `GuestChannelClient` audits writes and mkdir like exec
  (ADR-014):
  - a `started` record before dialing, then exactly one terminal record;
  - a `path_ref` from `tahiti-telemetry`'s `Pseudonymizer`, scoped by the
    artifact workspace binding.

**Tech Stack:** Rust (rustix 1.1, serde, tokio), the OpenAPI 3 protocol with
the oapi-codegen Go client, and shell contract and gate scripts.

**Spec:** `docs/superpowers/specs/2026-12-07-atomic-write-follow-ups-design.md`

## Global Constraints

- Memory-safe Rust only. No `unsafe` (`scripts/check-unsafe.sh`).
- Never weaken ADR-016:
  - confinement beneath the workspace handle;
  - `O_NOFOLLOW`;
  - atomic publication;
  - no partial target;
  - `check_target` refusals.
- No path, file name, content, or host path in any error message, audit
  record, log, or `Debug` output.
- Error messages are fixed strings.
- Protocol 1.8 is compatible with 1.7 clients. A caller negotiated below 1.8
  never receives the code `unconfirmed`.
- The reference key is at least `MIN_REFERENCE_KEY_BYTES` (32). The service
  refuses to start without it.
- No new third-party dependency. Workspace path dependencies (for example,
  `tahiti-telemetry` and `tahiti-artifacts`) are fine.
- Before each commit, run every check in `README.md` that covers the change.
  At minimum:
  - `cargo fmt --all --check`
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - the touched crates' tests
  - the contract scripts named in the task
- Semantic commit messages ending with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A write killed between linking the anonymous file to a temporary name
   and `renameat` (replace).** A complete, fsynced `.tahiti-write-*` file
   may remain. The target must be intact. This is tested by injection in
   Task 2.
2. **A 1.7 client receiving a post-publication failure.** It must get
   `internal` with status 500, never an unknown code. This is tested in
   Task 4.
3. **mkdir with `parents: true` on an existing directory.** It must audit
   `already_present`, not `created`, and never `failed`. This is tested in
   Task 5.
4. **The audit sink failing on the terminal record after a successful
   write.** The caller gets the audit error, exactly as exec does, and the
   sink holds only `started`. This is tested in Task 5.
5. **Two tenants writing the same path.** Their `path_ref` values differ,
   and the same tenant and path always gives the same `path_ref`. This is
   tested in Tasks 1 and 6.

---

### Task 1: `path` reference kind

**Files:**
- Modify: `crates/tahiti-telemetry/src/reference.rs`
- Test: `crates/tahiti-telemetry/tests/telemetry_schema.rs`

**Interfaces:**
- Produces: `ReferenceKind::Path`, where `as_str() == "path"`. Use it as
  `Pseudonymizer::reference(ReferenceKind::Path, workspace_binding, path)`,
  which returns `ref:path:<32 hex>`.

- [ ] **Step 1: Write the failing test**
  `path_references_are_scoped_by_workspace_binding`. Assert that:
  - the reference starts with `ref:path:`;
  - it has 32 hex characters after the prefix;
  - equal binding and path give equal references;
  - a different binding with the same path gives a different reference;
  - the same value under `ReferenceKind::Artifact` gives a different
    reference.
- [ ] **Step 2:** Run
  `cargo test -p tahiti-telemetry --test telemetry_schema path_references_are_scoped_by_workspace_binding`.
  Expect a compile failure: no `Path` variant.
- [ ] **Step 3:** Add the variant and the `"path"` arm in `as_str`. Update
  the `Pseudonymizer` doc comment: a path is scoped by its workspace
  binding.
- [ ] **Step 4:** Run `cargo test -p tahiti-telemetry --all-targets` and
  `./tests/telemetry_contract.sh`. Expect PASS. If the contract enumerates
  kinds, add `path` to it.
- [ ] **Step 5: Commit**
  `feat(telemetry): add a workspace-scoped path reference kind`.

### Task 2: Anonymous temporary files on Linux

**Files:**
- Modify: `crates/tahiti-guest-channel/src/files.rs`, at `begin_write`,
  `PendingWrite`, `finish`, and `create_temporary`
- Test: `crates/tahiti-guest-channel/src/tests.rs` (unit tests) and
  `crates/tahiti-guest-channel/tests/guest_binary.rs` (crash test)

**Interfaces:**
- Produces:
  - `PendingWrite.temporary: Option<String>` stays, and is now `None` while
    streaming on Linux.
  - A new private
    `enum Staging { Anonymous, Named }`, chosen per write:
    - try `O_TMPFILE` first;
    - on `EOPNOTSUPP`, `EISDIR`, or `EINVAL`, fall back to the named file.

  This is the builder's call from the spec. Per write is chosen because a
  workspace volume can be replaced under a running helper, and a probe at
  startup could go stale. Record that reason in a code comment.

- [ ] **Step 1: Write the failing unit test**
  `linux_write_leaves_no_named_entry_while_streaming`, behind
  `#[cfg(target_os = "linux")]`:
  - `begin_write` and `append` half the content;
  - list the parent with `rustix::fs::Dir`;
  - assert that no entry starts with `.tahiti-write-`;
  - `finish` and assert that the target content matches.
- [ ] **Step 2: Write the failing unit test**
  `linux_replace_window_leaves_only_a_complete_temporary`:
  - add a `#[cfg(test)]` thread-local fault hook, `FAULT_AFTER_STAGE_LINK`,
    that makes `finish` return `FileError::Rejected` right after the
    anonymous file is linked to its temporary name and before `renameat`;
  - with `overwrite: true`, assert that:
    - the target keeps its old content;
    - any remaining `.tahiti-write-*` entry has the full new content and
      size;
    - after `drop`, no `.tahiti-write-*` remains, because `Drop` removes
      the staged name.
- [ ] **Step 3: Write the failing integration test**
  `killing_the_helper_mid_write_leaves_no_entry`, in `guest_binary.rs`,
  behind `#[cfg(target_os = "linux")]`:
  - start the real `tahiti-guest` binary with the existing harness;
  - begin a 4 MiB write;
  - stream 1 MiB;
  - SIGKILL the helper process;
  - wait for it;
  - list the parent directory; it contains exactly the entries it held
    before the write.
- [ ] **Step 4:** Run
  `cargo build -p tahiti-guest-channel --bins && cargo test -p tahiti-guest-channel --lib tests::linux_ && cargo test -p tahiti-guest-channel --test guest_binary killing_the_helper_mid_write_leaves_no_entry`
  on Linux. Expect FAIL, because a named temporary file exists.
- [ ] **Step 5: Implement.** On Linux:
  - **`begin_write` / `create_temporary`:**
    `openat(&directory, ".", OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC, 0o600)`.
  - **`finish`, create:**
    `linkat(CWD, format!("/proc/self/fd/{}", file.as_raw_fd()), &directory, &name, AtFlags::SYMLINK_FOLLOW)`.
  - **`finish`, replace:**
    - link the same way to a fresh `temporary_name()`, retrying on
      `EEXIST` up to `TEMPORARY_ATTEMPTS`;
    - set `self.temporary = Some(name)`;
    - `renameat` over the target, as today.
  - **Other platforms:** keep the named path behind `cfg`. Keep `fchmod`,
    the fsyncs, and the identity check unchanged.
  - **Docs:** update the module doc comment.
- [ ] **Step 6:** Run `cargo test -p tahiti-guest-channel --all-targets`,
  which runs the whole existing ADR-016 suite on the new path. Expect PASS.
  Also run `./tests/guest_channel_contract.sh`.
- [ ] **Step 7: Write the test**
  `named_fallback_keeps_adr016_guarantees`:
  - force `Staging::Named` through a `#[cfg(test)]` hook;
  - run the existing round-trip, create-conflict, and symlink-swap
    assertions;
  - expect PASS.
- [ ] **Step 8: Commit**
  `feat(guest): stream writes into anonymous files so a crash leaves nothing`.

### Task 3: `unconfirmed` in the guest

**Files:**
- Modify: `crates/tahiti-guest-channel/src/files.rs` (`FileError`,
  `finish`) and `crates/tahiti-guest-channel/src/error.rs`
- Test: `crates/tahiti-guest-channel/src/tests.rs`

**Interfaces:**
- Produces:
  - `FileError::Unconfirmed`, serialized as `"unconfirmed"`;
  - `GuestChannelErrorCode::Unconfirmed`;
  - `GuestChannelError::unconfirmed()`, with protocol code
    `ErrorCode::Unconfirmed` (from Task 4) and the message
    `"written content may be visible but is not confirmed durable"`.
  - Until Task 4 lands, use `ErrorCode::Internal` and change it in Task 4.

- [ ] **Step 1: Write the failing tests.** Add `#[cfg(test)]` fault hooks
  `FAULT_DIRECTORY_FSYNC` and `FAULT_IDENTITY_CHECK`. Write:
  - `directory_fsync_failure_after_publish_is_unconfirmed`;
  - `identity_check_failure_after_publish_is_unconfirmed`.

  Each test runs create and replace. For each, assert that:
  - `finish` returns `Err(FileError::Unconfirmed)`;
  - the target holds the new content;
  - no `.tahiti-write-*` remains.

  Also write `checksum_failure_is_not_unconfirmed`: a wrong digest returns
  `ChecksumMismatch`, and the target is unchanged.
- [ ] **Step 2:** Run
  `cargo test -p tahiti-guest-channel --lib unconfirmed`. Expect a compile
  failure.
- [ ] **Step 3: Implement.** Every failure at or after the publishing
  `linkat` or `renameat` maps to `Unconfirmed`:
  - the named-fallback `unlinkat` of the temporary name;
  - the directory `fsync`;
  - both `stat` calls of the identity check;
  - the identity mismatch.

  Add the `into_channel_error` arm.
- [ ] **Step 4:** Run `cargo test -p tahiti-guest-channel --all-targets`.
  Expect PASS.
- [ ] **Step 5: Commit**
  `feat(guest): report post-publication failures as unconfirmed`.

### Task 4: Protocol 1.8 and service mapping

**Files:**
- Modify:
  - `crates/tahiti-protocol/src/error.rs`
  - `crates/tahiti-protocol/src/version.rs` (`PROTOCOL_MINOR = 8`)
  - `crates/tahiti-protocol/tests/protocol_contract.rs`
  - `protocol/openapi.yaml` (`info.version: 1.8.0`, and `unconfirmed` in
    the `ErrorCode` enum)
  - `protocol/go/model.gen.go` (regenerated)
  - `protocol/go/client/*`
  - `crates/tahiti-client/src/*`
  - `crates/tahiti-client/tests/conformance.rs`
  - every `protocol/fixtures/http/*.json` whose version is `1.7`
  - `crates/tahiti/src/error.rs`
  - `crates/tahiti/src/service.rs` (`guest_error`)
  - `crates/tahiti-guest-channel/src/error.rs` (switch to
    `ErrorCode::Unconfirmed`)
  - `docs/compatibility.md`, `protocol/README.md`, `docs/api-contracts.md`
- Create: `protocol/fixtures/http/error-write-unconfirmed.json` and
  `protocol/fixtures/http/error-write-unconfirmed-below-1-8.json`

**Interfaces:**
- Produces:
  - `ErrorCode::Unconfirmed` (`"unconfirmed"`).
  - `ServiceErrorKind::Unconfirmed`, with HTTP **500**. That status is the
    builder's call from the spec. A 4xx would blame the caller, and a 409
    implies a state the caller can wait on. 500 says the server failed with
    a possible side effect, and the clients don't auto-retry it.
  - The service sends `code: unconfirmed` only when the negotiated minor is
    at least 8. Below that it sends `internal`, also with 500.
  - Find where `ServiceError` builds its envelope with the negotiated
    version, and branch there. Follow how 1.6 handled
    `stale_lease` below 1.6.

- [ ] **Step 1: Write the failing tests.**
  - **Rust protocol contract:** `ErrorCode::Unconfirmed` round-trips as
    `"unconfirmed"`, and `PROTOCOL_MINOR == 8`.
  - **Golden exchanges:** in `error-write-unconfirmed.json`, a 1.8
    `writeFile` returns 500 with `unconfirmed`, and both clients surface
    the code. In `error-write-unconfirmed-below-1-8.json`, a 1.7-negotiated
    exchange returns 500 with `internal`.
  - **Service unit tests:** a guest `Unconfirmed` maps to 500 with
    `unconfirmed` at 1.8, and with `internal` at 1.7.
- [ ] **Step 2:** Run `cargo test -p tahiti-protocol --all-targets` and
  `cargo test -p tahiti-client --test conformance`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Bump the version and add the variant.
  - Move all the `1.7` fixtures to `1.8`, the same way commit `17f7ec0` did
    for 1.7. Leave the "negotiated below" fixtures at their lower versions.
  - Update OpenAPI and run
    `(cd protocol/go && go generate ./...)`.
  - Add `Unconfirmed` to `ServiceErrorKind` and the mapping in
    `guest_error`.
- [ ] **Step 4: Verify.** Expect all PASS:
  - `cargo test -p tahiti-protocol --all-targets`
  - `cargo test -p tahiti-client --all-targets`
  - `cargo test -p tahiti --all-targets`
  - `(cd protocol/go && go generate ./... && go test ./...)`
  - `git diff --exit-code protocol/go/model.gen.go` after regeneration
  - `./tests/protocol_schema_contract.sh`
  - `./tests/go_module_release_contract.sh`
  - `(cd integrations/petalflow && go vet ./... && go test -race ./...)`
- [ ] **Step 5: Commit**
  `feat(protocol): add the unconfirmed write error in protocol 1.8`.

### Task 5: File operation audit in the client

**Files:**
- Modify:
  - `crates/tahiti-guest-channel/src/audit.rs`
  - `crates/tahiti-guest-channel/src/client.rs` (`write_file`,
    `create_directory`)
  - `crates/tahiti-guest-channel/src/lib.rs` (exports)
  - `crates/tahiti-guest-channel/Cargo.toml` (add `tahiti-telemetry`)
- Test: `crates/tahiti-guest-channel/tests/guest_writes.rs`

**Interfaces:**
- Consumes: `ReferenceKind::Path` (Task 1) and
  `GuestChannelError::unconfirmed()` (Task 3).
- Produces, in `audit.rs`, mirroring the exec types:
  - `FileAuditOperation { Write, Mkdir }`.
  - `FileAuditOutcome { Started, Written, Created, AlreadyPresent, Rejected, Unconfirmed, Failed }`.
  - `FileAuditEvent`, with these fields:
    - `sandbox_id`, `lease_id`;
    - `operation`, `outcome`;
    - `error_code: Option<GuestChannelErrorCode as snake_case string>`;
    - `path_ref: String`;
    - `size: Option<u64>`, `sha256: Option<String>`, which are writes only;
    - `overwrite: Option<bool>` for writes, `parents: Option<bool>` for
      mkdir;
    - `recorded_at_unix_ms`.

    It uses `deny_unknown_fields`, and its `Debug` redacts the identifiers
    and `path_ref`.
  - `trait FileAuditSink: Send + Sync { fn record(&self, event: &FileAuditEvent) -> Result<(), FileAuditError>; }`.
  - `MemoryFileAuditSink` and `JsonlFileAuditSink`. The JSONL sink has the
    same mode-0600, 4 KiB cap, and `sync_all` behavior as
    `FileExecAuditSink`.
  - `pub struct FileAudit<'a> { pub sink: &'a dyn FileAuditSink, pub references: &'a Pseudonymizer, pub workspace_binding: &'a str }`.
  - New signatures:
    - `write_file(&self, session, audit: &FileAudit<'_>, request, content)`
    - `create_directory(&self, session, audit: &FileAudit<'_>, request)`

    Reads and lists are unchanged.
  - `GuestChannelError::audit()`'s message becomes `"audit storage failed"`,
    since it now covers files too. Update any test that asserts the old
    text.

- [ ] **Step 1: Write the failing tests** in `guest_writes.rs`:
  - **`file_audit_is_recorded_before_the_guest_is_contacted`.** A sink that
    fails every record. `write_file` returns `GuestChannelErrorCode::Audit`,
    and the target doesn't exist. Do the same for `create_directory`.
  - **`each_file_operation_records_started_then_one_terminal_outcome`.**
    A table over:
    - a successful create, which ends `Written`;
    - a write with `overwrite: false` on an existing file, which ends
      `Rejected` with `error_code: already_exists`;
    - mkdir new, which ends `Created`;
    - mkdir with `parents` on an existing directory, which ends
      `AlreadyPresent`;
    - a write to a symlinked parent, which ends `Rejected`.

    For each, assert that the sink holds exactly
    `[Started, <terminal>]`, with the same `path_ref`, and with `size` and
    `sha256` on both write records.
  - **`terminal_audit_failure_after_success_returns_the_audit_error`.** A
    sink that fails its second record. Assert the `Audit` error, and that
    the target was written.
  - **`lost_reply_after_full_upload_is_unconfirmed`.** Use a test guest
    that reads every chunk and then closes without replying. Assert that the
    client returns `GuestChannelErrorCode::Unconfirmed` and the terminal
    audit is `Unconfirmed`. Then close it before `ready`: assert the
    terminal audit is `Failed` and the client returns `Unavailable`, as
    today. Use the harness `guest_writes.rs` already uses for a fake guest;
    if there is none, use `tests/support`.
  - **`file_audit_never_contains_the_path`.** Write
    `secret-dir/payroll-2027.txt`. Serialize both events to JSON and
    format their `Debug`. Assert that neither string contains `secret-dir`
    or `payroll`.
- [ ] **Step 2:** Run
  `cargo test -p tahiti-guest-channel --test guest_writes`. Expect a compile
  failure.
- [ ] **Step 3: Implement.** In order:
  1. validate and authorize, as today;
  2. compute `path_ref`;
  3. record `Started`, mapping a failure to `audit()`;
  4. run the operation;
  5. map the result to the terminal outcome:
     - `Written` or `Created`, or `AlreadyPresent` when
       `created == false`;
     - `Rejected` for guest path or policy refusals (`Rejected`,
       `AlreadyExists`, `IsADirectory`, `NotADirectory`,
       `UnsupportedFileType`, `NotFound`, `ChecksumMismatch`,
       `QuotaExceeded`);
     - `Unconfirmed`;
     - otherwise `Failed`;
  6. record it, where a failure returns `audit()`, exactly as `exec` does.

  In `write_file`, track whether the final chunk was flushed. A
  `next_file_event` error or timeout after that point returns
  `GuestChannelError::unconfirmed()`.
- [ ] **Step 4:** Run `cargo test -p tahiti-guest-channel --all-targets`
  and `./tests/guest_channel_contract.sh`. Expect PASS.
- [ ] **Step 5: Commit**
  `feat(guest): audit file writes and directory creation before effect`.

### Task 6: Service wiring and deployment

**Files:**
- Modify:
  - `crates/tahiti/src/config.rs` (`AuditDocument` gains `files: PathBuf`
    and `reference_key: PathBuf`; `AuditPaths` the same)
  - `crates/tahiti/src/startup.rs`
  - `crates/tahiti/src/service.rs` (`ServiceParts`, `write_file`,
    `create_directory`)
  - `crates/tahiti/Cargo.toml` (add `tahiti-telemetry` and
    `tahiti-artifacts`)
  - `deploy/service/tahiti.yaml`
  - `deploy/service/install-service.sh`
  - `tests/control_plane_contract.sh`
  - `docs/configuration.md`, `docs/install.md`, `docs/operations.md`
- Test: `crates/tahiti/tests/startup.rs` and the service's file-operation
  tests, wherever `write_file` is tested today (`rg "fn .*write_file" crates/tahiti/tests`)

**Interfaces:**
- Consumes: `FileAudit`, `JsonlFileAuditSink`, `Pseudonymizer`, and
  `ArtifactScope::new(tenant, workspace)?.workspace_binding()`.
- Produces:
  - `ServiceParts { file_audit: Arc<dyn FileAuditSink>, references: Arc<Pseudonymizer>, .. }`.
  - Config: `audit.files` and `audit.reference_key`. The key file is read
    once at startup with the same loader `record_key` uses, and its bytes
    are zeroized after `Pseudonymizer::new`.
  - Deploy: Secret `tahiti-reference-key`, mounted read-only at
    `/etc/tahiti-reference-key`, mode 0440. The same key operators already
    provision for the brokers (ADR-043).

- [ ] **Step 1: Write the failing tests:**
  - **`startup_refuses_a_missing_reference_key`** and
    **`startup_refuses_a_short_reference_key`**: a 31-byte key gives
    `StartupError::Configuration`.
  - **`service_file_audit_scopes_path_refs_by_workspace`**: two tenants
    write the same path through the service; their `path_ref` values
    differ, and a repeat write by tenant A matches A's first.
  - Extend `tests/control_plane_contract.sh` to require `reference_key` in
    the sample config and the Secret mount in `tahiti.yaml`.
- [ ] **Step 2:** Run `cargo test -p tahiti --all-targets` and
  `./tests/control_plane_contract.sh`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Wire `JsonlFileAuditSink::new(&audit.files)` and the `Pseudonymizer`
    into `ServiceParts`.
  - In `Service::write_file` and `create_directory`, build the binding from
    `authorization.tenant()` and `authorization.workspace()` and pass
    `FileAudit`. A binding error is `ServiceError::internal()`.
  - Update the sample configs and fixtures that the tests and
    `verify-default-install.sh` use.
- [ ] **Step 4:** Run `cargo test -p tahiti --all-targets`,
  `./tests/control_plane_contract.sh`, `./tests/release_docs_contract.sh`,
  and `./tests/guest_delivery_contract.sh`. Expect PASS.
- [ ] **Step 5: Commit**
  `feat(service): audit file operations with keyed path references`.

### Task 7: Gate, ADRs, and the release register

**Files:**
- Modify:
  - `scripts/verify-phase2-gate.sh` and `tests/phase2_exit_gate_contract.sh`
  - `docs/phase2-exit-gate.md`
  - `docs/adr/016-atomic-workspace-writes.md`: an "Amendment (#77)"
    section, with Consequences rewritten
  - `docs/adr/043-telemetry-schema.md`: the `path` kind row
  - `docs/guest-channel.md`
  - `docs/release-blockers.md`
  - `docs/release-checklist.md`
  - `README.md`, if its check list changes

- [ ] **Step 1: Write the failing gate contract.** Add the new exact test
  names to `tests/phase2_exit_gate_contract.sh`:
  - `linux_write_leaves_no_named_entry_while_streaming`
  - `killing_the_helper_mid_write_leaves_no_entry`
  - `directory_fsync_failure_after_publish_is_unconfirmed`
  - `identity_check_failure_after_publish_is_unconfirmed`
  - `file_audit_is_recorded_before_the_guest_is_contacted`
  - `each_file_operation_records_started_then_one_terminal_outcome`
  - `file_audit_never_contains_the_path`

  Run it and expect FAIL, because the script lacks them.
- [ ] **Step 2:** Add them to `verify-phase2-gate.sh` under a new
  "Atomic write follow-ups (#77)" heading, using `guest` or `guest_unit`.
  Run the contract and expect PASS. Run the gate script on Linux if it's
  available; otherwise note that CI's Phase 2 gate job runs it.
- [ ] **Step 3: Docs.**
  - **ADR-016 amendment:** anonymous staging and its fallback; the replace
    window; `unconfirmed` and what callers must do; the audit ordering;
    `path_ref`.
  - **`release-blockers.md`:**
    - move B6 to "Closed for Phase 8" with #77;
    - move B7 there with #108 and its evidence file;
    - add R2 for #195 (per-profile crypto-shred), owner "Project
      maintainer", status "Accepted for #57 (2026-12-07)";
    - set R1's status to "Accepted by the maintainer for a later phase
      (2026-12-07)".
  - **`release-checklist.md`:** remove B6 from ADR-016's open gaps and B7
    from ADR-032's.
- [ ] **Step 4:** Run `./tests/release_docs_contract.sh`,
  `./tests/phase2_exit_gate_contract.sh`, and `./tests/bootstrap_contract.sh`.
  Expect PASS.
- [ ] **Step 5: Commit**
  `docs(adr): record the atomic write follow-ups and close B6`.

### Task 8: Full verification and PR

- [ ] **Step 1: Run every check.** Run the full `README.md` check list that
  can run on this machine:
  - fmt, clippy, the workspace tests, `check-unsafe.sh`, `cargo deny check`;
  - every contract script touched above;
  - the Go module and PetalFlow tests.

  Record each command that can't run locally (Linux-only gates and live
  cluster scripts) and why.
- [ ] **Step 2: Push and open the PR.**
  - Push `feature/issue-77-atomic-write-follow-ups`.
  - Run `gh pr create` against `main`, non-draft, with `Closes #77` in the
    body. Push and `gh` run with the sandbox disabled.
- [ ] **Step 3: Confirm the head and CI.**
  - Confirm that the PR's head SHA equals local `HEAD`.
  - Wait for CI, and confirm that the CI run's SHA equals `HEAD`.
  - Report each job's result, with links.
