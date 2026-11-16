# ADR-014: Process-tree cancellation and exec budgets

- Status: Accepted
- Date: 2026-11-16

## Context

ADR-013 killed only the direct child of a command. A command can detach
descendants with `setsid`, a double fork, or a background job. Those keep
running after the command exits, times out, or is cancelled. TH-02.3 requires
that no descendant outlives its command, that cancellation produces a stable
result, and that budgets are enforced outside the hostile guest and audited.

## Decision

### Containment shim

- The guest helper runs each command through a per-command shim: its own
  binary, started as `tahiti-guest --exec-shim <max_processes> <max_file_bytes>
  -- argv…`. The helper passes the workspace cwd and cleared environment
  (ADR-013) through unchanged.
- The shim:
  - becomes a Linux child subreaper, so orphaned descendants, including
    `setsid` and double-fork escapees, are reparented to it;
  - applies `RLIMIT_NPROC` (Linux), `RLIMIT_FSIZE`, and `RLIMIT_CORE=0`, with
    hard limit equal to soft limit, so the command cannot raise them;
  - starts the command in its own process group with stdin closed.
- The shim's stdin is a control pipe from the helper, and end-of-file means
  stop. The helper closes it on deadline, cancellation, output-limit
  exhaustion, or a dropped session. A crashed helper closes it too.
- On a stop, and also after the command exits on its own, the shim repeatedly:
  - sends SIGKILL to the command's process group;
  - on Linux, walks `/proc` and SIGKILLs every live descendant;
  - reaps;
  until nothing remains. If anything is still alive after 400 passes (about
  2 s), the shim aborts rather than report an ordinary result.
- The shim's exit status mirrors the command, by exit code or by killing
  itself with the same signal. A command that cannot start yields 127. The
  helper rejects non-executable programs before spawning, so that case is
  rare.
- The helper does not use `kill_on_drop`: a SIGKILLed shim could not contain
  its tree. After closing the control pipe, the helper gives the shim 2
  seconds to finish before killing it directly.

### Cancellation

- After the exec request, any further input from the manager stops the
  command: a `cancel` frame, end of stream, or garbage. The guest then sends
  one terminal frame, `cancelled`.
- The manager's `GuestChannelClient::exec` takes a cancel future. It also
  re-checks the lease, owner, authorization, and credential every 100 ms, and
  sends `cancel` when any of them stops being valid.
- The guest additionally caps every exec deadline at its bundle expiry, so a
  command never outlives the guest's credential.
- The result is always the guest's confirmed terminal status. A command that
  finished just before the cancel arrived reports its real exit, with no
  success hidden behind a cancel. A guest that does not confirm within 5
  seconds yields `unavailable`, never success.

### Budgets

| Budget | Where it is enforced |
| --- | --- |
| CPU, memory | Pod limits (1 CPU, 1 GiB), enforced by the runtime. Kata sizes the VM from them. Authoritative. |
| Disk | `emptyDir` size limits (workspace 1 GiB, tmp 256 MiB), enforced by the runtime. Authoritative. |
| Processes | `RLIMIT_NPROC`, default 512, applied in the shim. Under Kata, guest processes run on the VM's own kernel, so the host pod's `podPidsLimit` does not count them. VM memory is the runtime backstop. |
| File size | `RLIMIT_FSIZE`, default 1 GiB, applied in the shim. |
| Duration | Request deadline, capped at bundle expiry, enforced by the helper. |
| Output | 1 MiB per exec (ADR-013), enforced by the helper and checked by the manager. |

### Audit

- Each exec records a `started` event before the guest is contacted and one
  terminal event afterwards. Terminal events are `exited`, `signaled`,
  `timed_out`, `output_limit_exceeded`, `cancelled` (with a reason:
  `requested` or `lease_ended`), `rejected`, or `failed`.
- Each event carries sandbox, lease, exit code or signal, output byte count,
  and time. It never contains argv, cwd, or output.
- Recording goes through an `ExecAuditSink`. The memory sink is for tests; the
  append-only JSONL file sink is owner-only and fsyncs every event.
- If the `started` event cannot be recorded, the command does not run. A
  terminal event that cannot be recorded turns the result into an `audit`
  error.

## Consequences

Background jobs, `setsid`, and double-fork descendants are killed on every
termination path. A fork storm stops at the process limit and ends at its
deadline. Budget exhaustion and cancellation are visible both in the result
and in the audit trail.

The subreaper and `/proc` sweep are Linux-only, and the guest runs on Linux. On
other platforms (developer machines) only the process group is killed, so
`setsid` escapes there; the escape tests run on Linux in CI.

`RLIMIT_NPROC` counts every process of the guest user. Concurrent commands in
one sandbox therefore share the budget, and a fork storm in one can stop
another from starting processes until the first one ends.

The kill sweep cannot kill a process running as a different user. The pod's
`allowPrivilegeEscalation: false` (no_new_privs) prevents setuid binaries from
creating one; if one ever existed, the shim would abort and the runtime's
teardown at lease end is the backstop.
