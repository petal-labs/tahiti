# ADR-016: Atomic workspace writes and directory creation

- Status: Accepted
- Date: 2026-11-16

## Context

Agents need to create and replace files and create directories in their
sandbox workspace. The guest is hostile and can race the helper. It can swap
a path component or the target for a symlink, plant hard links to files outside
the workspace, or fill the disk. A write that fails halfway, or a manager that
disconnects mid-stream, must never leave a truncated or mixed target. Overwrite
and durability must be explicit, not inferred.

## Decision

### Protocol

- Protocol 1.4 adds `FileWriteRequest`, `FileWriteResult`,
  `DirectoryCreateRequest`, and `DirectoryCreateResult`, served at
  `/v1/files/write` and `/v1/files/mkdir`. 1.4 is compatible with 1.3 clients.
- Both requests require the `fs.write` scope and the lease's `sandbox_id`.
  `fs.read` does not imply `fs.write`.
- A write declares `size`, at most 16 MiB, and the lowercase hex `sha256` of
  the complete content. The REST write carries the request as JSON in the
  `Tahiti-File-Write` header and the raw content as the body.
- `overwrite` defaults to false. When false, any existing entry fails with
  `already_exists`. When true, an existing regular file is replaced. A
  directory (`is_a_directory`), symlink, or special file
  (`unsupported_file_type`) is never replaced.
- `mkdir` creates one directory. With `parents`, it also creates missing
  parents and accepts an existing directory, reporting `created: false`.
  Without `parents`, an existing entry fails with `already_exists`.

### Transport

On the guest channel the manager sends the write request. The guest validates
it, resolves the parent, checks the target, and replies `ready`. The manager
then streams the content in chunks of at most 32 KiB. The guest replies once
after the declared size has arrived: `written`, with size, digest, and
modification time, or an error. A stream that ends early, a malformed chunk,
or the 60-second write deadline closes the connection without a commit.

### Atomicity and confinement

- The parent directory is resolved beneath the workspace handle without
  following symlinks, exactly as reads are (ADR-015). Writes never create
  parent directories implicitly.
- Content streams into a new temporary file, `.tahiti-write-<random>`, created
  in the parent directory with `O_CREAT | O_EXCL | O_NOFOLLOW`. A planted
  entry cannot be reused or followed. All content is written through that
  handle, never by path.
- When the declared size has arrived, the guest compares the SHA-256 and
  fsyncs the file. It then publishes the file in one step:
  - **Replace** (`overwrite: true`): `renameat` over the target. A rename
    replaces the directory entry and never writes through it. A symlink or hard
    link swapped in at the last moment is therefore replaced, not followed, and
    an outside file that shares an inode with the old target is unchanged.
  - **Create** (`overwrite: false`): `linkat` to the target name, then unlink
    the temporary name. Unlike a rename, a link fails atomically if the name
    already exists, so there is no window in which a concurrently created file
    is clobbered.
- After publishing, the guest fsyncs the parent directory. It then checks that
  the published entry is the inode it wrote.
- Directories are created with `mkdirat` beneath an already-open parent, each
  reopened with `O_DIRECTORY | O_NOFOLLOW`, and their parent is fsynced.

### Failure, quota, and durability

- Any failure before publication removes the temporary file, so the target
  keeps its previous content or stays absent. This covers a checksum or size
  mismatch, disk exhaustion, a closed stream, a deadline, and a dropped
  connection.
- `ENOSPC`, `EDQUOT`, and `EFBIG` map to `quota_exceeded`. On the first such
  failure the guest truncates and removes the temporary file to release the
  space. It drains the rest of the stream so that it can still send its
  single reply.
- The workspace budget is enforced outside the helper. The Phase 2 pod uses a
  bounded `emptyDir`; ADR-028 introduces the encrypted persistent volume
  control boundary that a production storage adapter mounts in its place. A
  volume that reports `ENOSPC` triggers the path above. When the kubelet
  enforces `sizeLimit` by evicting the pod instead, the pod is destroyed, and
  no partial target survives because nothing outside the pod reads it.
- A `written` reply means the content and its directory entry were fsynced.
  An error reported after publication (an fsync of the directory, or the
  identity check) means the new content may be visible but is not confirmed
  durable. The manager must treat that write as failed.

### Errors

New stable refusals are `already_exists`, `quota_exceeded`, and
`checksum_mismatch`. Like the read errors, their messages are fixed strings
that never include a path.

## Consequences

Symlink swaps, traversal, special files, races, and disk exhaustion cannot
alter files outside the workspace or leave a partially written target.

A helper killed mid-write, for example by eviction or OOM, can leave a
`.tahiti-write-*` file with partial content next to the target. The target
itself is intact, and such files are visible in listings.

A guest that swaps the temporary name during the brief publish step can make
the commit fail its identity check. This only affects that guest's own
workspace. Writes and directory creation are not audited, matching reads;
exec audit (ADR-014) covers command execution.
