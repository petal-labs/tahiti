# ADR-013: Guest exec without an implicit shell

- Status: Accepted
- Date: 2026-11-16

## Context

Phase 2 runs commands inside a sandbox over the authenticated guest channel
from ADR-012. Both ADR-009 and ADR-012 require a separate decision on framing
and backpressure before streaming exec ships. The command, its arguments, and
its working directory come from untrusted input. A shell would let that input
choose what actually runs, and inherited environment variables would let it
change how a trusted program behaves.

## Decision

- Protocol 1.2 adds an optional `cwd` to the public `ExecRequest`. It is a
  workspace-relative path of 1–1,024 bytes made of normal components. Absolute
  paths, empty components, `.`, `..`, and NUL are rejected. When `cwd` is
  absent, the workspace root is used. The closed schema still has no
  environment, shell, or user field, so those fail as unknown fields. 1.2 is
  compatible with 1.1 clients.
- The program is `argv[0]` and must be an absolute path, so no `PATH` search
  happens. The guest calls it directly with the remaining argv elements as
  literal arguments. No shell is ever invoked, so metacharacters have no
  special meaning.
- The guest canonicalizes `cwd` against the canonical workspace root, following
  symlinks. It accepts only an existing directory that is still inside the
  root.
- The child's environment is cleared and then set to exactly
  `PATH=/usr/local/bin:/usr/bin:/bin` and `HOME=<workspace root>`. Stdin is
  closed. The child runs as the guest helper's non-root user (ADR-012).
- Authorization:
  - The manager requires an active, owner-bound lease and a credential for the
    same binding.
  - The request's `sandbox_id` must match the lease target.
  - The request's scopes must contain `process.exec`. The caller declares
    these scopes, so this check guards against unintended exec rather than
    granting policy. Per-command policy arrives with the policy engine.
  - The guest re-checks argv, scope, and `cwd` on its own.
- Wire format: one request frame of up to 65,536 bytes, then a stream of
  newline-delimited JSON frames from the guest, each at most 4,096 bytes.
  - Output frames are `stdout` or `stderr` and carry at most 2,048 raw bytes,
    base64-encoded.
  - Exactly one terminal frame ends the stream: `exit` with a status of
    `exited` (with `code`), `signaled` (with `signal`), `timed_out`, or
    `output_limit_exceeded`.
  - A request the guest refuses gets one bare `rejected` frame and no output.
    The frame does not say which check failed. A structurally malformed
    request gets no response at all.
- Limits:
  - The deadline is the request's `timeout_ms` (1–300,000). When it expires,
    the guest kills and reaps the child and reports `timed_out`.
  - Combined stdout and stderr is limited to 1 MiB. The guest delivers exactly
    the budget, then kills the child and reports `output_limit_exceeded`.
  - The manager rejects any stream that exceeds the budget, has malformed
    frames, sends a frame after the terminal frame, or ends without one.
- Backpressure: the guest writes each frame before it reads more output. A
  slow manager therefore fills the child's pipe and pauses the child instead of
  growing a buffer. The child's own deadline still applies. An outer bound of
  the deadline plus 5 seconds covers a manager that stops reading entirely.
  When a session is dropped, the child is killed (`kill_on_drop`).

## Consequences

Shell injection strings, environment injection, unauthorized directories, and
oversized argv or output fail closed with stable errors: `invalid_request` or
`forbidden` from the manager, `rejected` from the guest. Command output is
delivered to the caller and never logged.

Working-directory confinement controls only where a command starts. A process
running as the guest user can still change directory on its own, so the
sandbox (not `cwd`) is the isolation boundary.

Only the direct child is killed. Killing the whole process tree and enforcing
runtime resource quotas are TH-02.3. A grandchild that keeps a pipe open
delays the terminal frame until the deadline.

The public REST exec endpoint still only accepts work (HTTP 202). Streaming to
external clients will be decided when that endpoint is served.
