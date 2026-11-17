# Known issues

Limitations found during implementation that are accepted for now and tracked
for follow-up. Each entry names the boundary it affects, why it was not fixed
immediately, and the tracking issue. Remove an entry when its fix merges.

| ID | Area | Issue | Status |
| --- | --- | --- | --- |
| KI-001 | Workspace writes | Orphaned temporary files after a helper crash | Open, #77 |
| KI-002 | Workspace writes | Errors after publication look the same as "unchanged" | Open, #77 |
| KI-003 | Workspace writes | Writes and directory creation are not audited | Open, #77 |

## KI-001: Orphaned temporary files after a helper crash

- **Found in:** #18 (ADR-016).
- **Impact:** if the helper is killed mid-write, a `.tahiti-write-*` file
  with partial content remains beside the target. The target is intact and
  confinement holds, but the file is visible in listings and uses workspace
  quota.
- **Why not fixed yet:** the clean fix is Linux `O_TMPFILE` publication through
  `/proc/self/fd`, with a named fallback elsewhere. It needs verification under
  gVisor and Kata. A startup sweep was rejected because it would delete agent
  files that use the prefix.
- **Workaround:** none needed for correctness. Such files can be deleted once
  no write is in progress.

## KI-002: Errors after publication look the same as "unchanged"

- **Found in:** #18 (ADR-016).
- **Impact:** if the directory fsync or the post-publish identity check
  fails, the reply is an ordinary error, but the new content may already be
  visible. A caller cannot tell this from a failure that left the target
  unchanged.
- **Mitigation:** easy and partial. Add a dedicated stable error code meaning
  "visible but not confirmed durable". The underlying uncertainty cannot be
  removed, because a retried fsync does not prove durability.
- **Workaround:** treat any write error as an unknown target state and read
  the file back, or rewrite it, before relying on it.

## KI-003: Writes and directory creation are not audited

- **Found in:** #18 (ADR-016).
- **Impact:** exec has a fail-closed audit sink (ADR-014), but file writes and
  `mkdir` leave no audit record. #46 requires audit correlation for file
  operations.
- **Why not fixed yet:** someone must first decide whether audit records
  include the path, which may be private content (exec audit omits argv). The
  options are no path, a keyed hash, or the full path.
- **Workaround:** none. Plan to fix this before #46.
