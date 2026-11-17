# ADR-015: Confined workspace reads and listings

- Status: Accepted
- Date: 2026-11-16

## Context

Agents need to read and list files in their sandbox workspace. The guest is
hostile and can race the helper: it can swap a path component for a symlink
between a check and a use, plant hard links to files outside the workspace, or
create FIFOs and sockets that hang or misbehave when opened. Canonicalizing a
path and then opening it, as ADR-013 does for an exec working directory, leaves
a window between the check and the open. Errors must not disclose host paths.

## Decision

### Protocol

- Protocol 1.3 adds `FileReadRequest`, `FileListRequest`, `FileReadResult`,
  `FileListing`, `FileEntry`, and `FileKind`, served at `/v1/files/read` and
  `/v1/files/list`. 1.3 is compatible with 1.2 clients.
- Paths are workspace-relative and made of normal components, using the same
  rule as exec `cwd`.
- Both requests require the `fs.read` scope and the lease's `sandbox_id`.
  The schemas are closed, so fields such as `follow_symlinks` are rejected.
- A read returns at most 32,768 bytes, base64-encoded, starting at `offset`
  (at most 2^63−1). It reports the file size and modification time, and `eof`
  when the range reaches the end. Larger files are read in pages.
- A listing returns at most 1,000 entries. Each carries name, kind (`file`,
  `directory`, `symlink`, `other`), size (regular files only; otherwise 0),
  and modification time in milliseconds. Entries are sorted by name bytes with
  no duplicates, and `omitted` counts entries beyond the limit or with
  non-UTF-8 names. The protocol models reject a listing that violates any of
  this.

### Confinement

- The guest opens the workspace directory once at startup and keeps the
  handle. Every operation resolves beneath that handle, never by joining path
  strings.
- Each directory component is opened with `openat(parent, name, O_DIRECTORY |
  O_NOFOLLOW)`. A symlink, swapped in at any moment, makes that open fail
  atomically rather than be followed.
- Before opening a file, the guest inspects the final entry with `fstatat(…,
  AT_SYMLINK_NOFOLLOW)`. It must be a regular file with exactly one hard link.
  Anything else is refused: a hard link can name a file outside the workspace,
  and devices, FIFOs, and sockets are not readable workspace content.
- The file is then opened with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, so a FIFO
  swapped in at the last moment cannot block the helper. The open handle is
  checked again: it must still be a regular file with the same device and
  inode, and one link.
- Listings use the same component walk and never follow symlinks. Symlinks are
  listed as `symlink`, with size 0 and no target.

### Errors

- Refusals are stable: `invalid_request`, `not_found`, `not_a_directory`,
  `is_a_directory`, `unsupported_file_type` (symlinks, hard links, and special
  files), and `rejected` (missing scope or no workspace).
- Messages are fixed strings and never include the requested path, the
  workspace path, or any host path.

## Consequences

Traversal and absolute paths fail validation. Symlinks, hard links to outside
files, special files, and check-then-use swaps cannot make the helper read
outside the workspace. Two defenses overlap against a last-moment swap of the
final component: the no-follow open and the post-open inode check. Each was
shown to stop such a swap on its own.

Legitimate files with several hard links inside the workspace are also refused
until a write API (TH-02.5) can copy them.

A directory with more than 100,000 entries is listed from the first 100,000
names read, so which entries appear is then not deterministic. Below that
size, results are fully deterministic.

File reads are not audited; exec audit (ADR-014) covers command execution. The
public REST endpoints are schema-only until the control-plane server is
implemented; the guest channel serves them today.
