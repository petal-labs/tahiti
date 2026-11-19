# ADR-040: Governed PetalFlow exec and file tools

- Status: Accepted
- Date: 2026-11-18

## Context

PetalFlow agents need to run commands and use files in their Tahiti
sandbox. Model output is untrusted, so it must never be able to:
- choose an arbitrary program, a shell, a sandbox, a scope, or a tenant;
- escape the workspace;
- reuse an approval.

PetalFlow already governs tools with manifests, tool policy, and approval
grants. Three gaps remain:
- **Policy is opt-in.** When no policy evaluator is installed, a tool
  invocation proceeds.
- **Legacy grants are still honored.** Since v1.1.0, PetalFlow binds a
  grant to its reference and an arguments digest, but it still accepts
  unbound legacy grants for compatibility. The tool node, not the tool, owns
  single use.
- **Tools don't see their run.** A tool invocation does not receive its run
  ID.

The Tahiti protocol (ADR-009, version 1.5) and its clients (ADR-038) already
validate every request, and Tahiti authorizes each one by the client's
mutual-TLS identity and lease.

## Decision

The package `computer` in `integrations/petalflow` provides one PetalFlow
native tool, `computer`, with five actions:

| Action | Protocol operation | Scope | Classification |
| --- | --- | --- | --- |
| `exec` | `execSandbox` | `process.exec` | `side_effect` |
| `read_file` | `readFile` | `fs.read` | `readonly` |
| `list_files` | `listFiles` | `fs.read` | `readonly` |
| `write_file` | `writeFile` | `fs.write` | `side_effect` |
| `create_directory` | `createDirectory` | `fs.write` | `side_effect` |

`Tool.Manifest()` is a valid native-transport manifest, and
`Tool.PetalTools()` gives one `computer.<action>` tool per enabled action for
LLM and tool nodes. Both paths run the same governed invocation.

### Operator configuration

`ParseConfig` reads the registration config, which only the operator
controls:
- `sandbox_id`;
- `actions`, the enabled actions;
- `commands`, the allowed programs;
- `max_timeout_ms`, the exec timeout ceiling (at most 300,000; 60,000 by
  default).

The keys are closed, so nobody can configure scopes, runtimes, tenants, or
policy here.

Broad exec is refused when the configuration is parsed:
- exec needs at least one command;
- each command is an exact, clean, absolute path with no wildcard and at most
  127 arguments;
- every command declares `interpreter: true` or `false`, meaning whether it
  can run arbitrary code;
- with `write_file` or `create_directory` enabled, every command must be
  `interpreter: true`. Files the agent writes can steer any program through
  its configuration, scripts, or hooks, so the operator acknowledges that
  instead of relying on a list of names;
- without workspace writes, known code runners still cannot be `false`:
  - shells, `env`, `sudo`, and language runtimes run code from their
    arguments;
  - build tools such as `cargo`, `make`, `go`, `npm`, and compilers run code
    from workspace files, and so does `hg`;
  - names are matched by family after stripping version suffixes, so
    `python3.12`, `gcc-13`, and `x86_64-linux-gnu-gcc` count;
- `git` can be `false` only when its `subcommands` are limited to read-only
  ones: `status`, `diff`, `log`, `show`, `ls-files`, `rev-parse`, `blame`,
  and `grep`. Otherwise `git config` could name a command, such as
  `core.fsmonitor` or a hook, that a later git command runs.

Each command can also restrict its arguments:
- `subcommands` lists the only values allowed as `argv[1]`, and may not
  contain options.
- `options` is an allowlist. Any argument starting with `-` must equal a
  listed option, or be `--option=value` for a listed `--option`. With no
  list, no options are allowed. An allowlist, unlike a deny-list, also
  refuses the abbreviations and short aliases a program would accept, such
  as git's `--upload-p` or `-u` for `--upload-pack`.
- `deny_args` lists argument prefixes refused anywhere in `argv`, even when
  listed in `options`.

Built-in denied prefixes always apply, as a second layer, to common tools
whose options run configured programs or reach outside the workspace:
- **git:** `-c`, `-C`, `--config`, `--exec`, `--upload-pack`,
  `--receive-pack`, `--git-dir`, `--work-tree`, `--namespace`,
  `--super-prefix`, `--exec-path`, and `--template`;
- **cargo:** `--config` and `-Z`.

Configuration passed with a single invocation is refused, so a registration
cannot widen what the operator set.

### One invocation, in order

Each step below runs before anything reaches Tahiti:
1. **Action.** It must be known and enabled.
2. **Inputs.** Each action has a closed input schema. Any undeclared key is
   refused, including `tenant_id`, `workspace_id`, `sandbox_id`, `scopes`,
   `version`, `env`, and `shell`. Paths must be workspace-relative normal
   components. Exec's `argv[0]` must exactly match an allowed program, within
   its argument limit, subcommands, and denied options. The timeout may not
   exceed the ceiling.
3. **Policy.** A PetalFlow policy evaluator must be in the context; without
   one the tool fails closed with `policy_unavailable`. The evaluator is
   classification-aware when it supports that, so `side_effect` actions can
   require approval. `allow` proceeds, and `deny` or an unknown decision
   refuses.
4. **Approval.** For `needs_approval`, a grant for the `computer` tool must
   be present; without one the code is `approval_required`. Then:
   - the grant must be bound to this exact invocation: its reference, such
     as `computer.exec`, and its arguments digest must match. A legacy
     unbound grant, or one for other arguments, is `approval_not_granted`;
   - the approval store must claim the approval ID for the same reference
     and digest. An ID no operator recorded, or one recorded for another
     action, is `approval_not_granted`. So is one recorded for other
     arguments, and that attempt spends the approval;
   - an approval is claimed once; reuse is `approval_replayed`.
5. **Protocol.** The Tahiti client validates the request again and sends it
   under the run's lease. Tahiti authorizes it by mutual TLS and lease.

Between the inputs and the policy, the tool takes the lease the run holds
on its sandbox from the lifecycle Guard's session (ADR-041). Outside a
Guard, before the sandbox is acquired, or after it is released, there is no
lease. The tool then refuses with `lease_unavailable`, before policy and
approval, so no approval is spent. A worker that a resume superseded is
refused by Tahiti as `tahiti_error: server:stale_lease`.

The sandbox comes from configuration, and the scope from the action, never
from the model. The adapter imports no HTTP or process package; a contract
check enforces that, so the Tahiti client is its only way out.

### Approval store

The arguments digest is PetalFlow's `tool.ArgumentsDigest` of the action's
reference and its arguments; `ArgumentsDigest` computes it for an action.
PetalFlow's tool node puts it in each `ToolApprovalRequest`, its
`approval.requested` and `approval.decided` events, and the grant it attaches
after approval.

The grant alone is not authority. It travels in the invocation context, and
trusted code could build or move one. The `ApprovalStore` holds what
operators actually approved:
- `RecordApprovals` wraps PetalFlow's tool-approval handler. When an operator
  approves a `computer` request, it records the approval ID with the exact
  reference and arguments digest of that request. An approved request
  without a digest cannot be bound, so the handler fails and the run stops.
- The tool claims an approval only if it was recorded for this exact
  reference and digest. A claim with other arguments spends the approval:
  it signals a grant that does not match what the operator saw. This matches
  PetalFlow, which spends an approval when a resumed run rebuilds different
  arguments.
- A durable approval bridge may answer with the ID of a stored decision it
  replays. If that decision was for other arguments, the claim fails before
  anything reaches Tahiti.

Storage:
- `MemoryApprovals` is bounded. When full, it refuses new approvals rather
  than forgetting used ones, which would let them be recorded and used
  again.
- A deployment that resumes runs across workers supplies a durable
  `ApprovalStore` backed by its approval records, keyed by approval ID,
  reference, and digest.
- PetalFlow's own `ToolApprovalInvocationVerifier` also claims an approval
  once. It is separate from this store and must not be backed by it, or the
  tool's claim would see every approval as replayed.

If an invocation crashes after its approval is claimed, the approval can't
be used again, so the action needs a fresh approval. That fails closed.

### Results and limits

- **exec** returns `accepted: true` only. Protocol 1.6's exec is unary and
  has no output stream, so programs report through workspace files.
- **read_file** returns at most 32,768 bytes per call: `text` for UTF-8,
  otherwise `data_base64`, with the offset, size, and end-of-file flag.
- **list_files** returns at most 1,000 entries.
- **write_file** sends at most 16 MiB of text. The adapter computes the size
  and SHA-256 itself.
- **create_directory** reports whether it created the directory.

### Errors and audit

Errors carry a stable code:
- `action_disabled`
- `invalid_input`
- `command_not_allowed`
- `policy_unavailable`
- `policy_denied`
- `approval_required`
- `approval_not_granted`
- `approval_replayed`
- `approval_unavailable`
- `lease_unavailable`
- `tahiti_error`

A `tahiti_error` also carries the client's stable kind, such as
`server:forbidden`. Policy refusals unwrap to PetalFlow's
`ErrToolPolicyDenied` and `ErrToolApprovalRequired`.

Every invocation emits one event: `tahiti.computer.denied`, `completed`, or
`failed`. The event carries:
- the action and sandbox;
- the policy decision;
- the approval ID, when there is one;
- `arguments_digest`, the same digest as PetalFlow's approval events, so an
  invocation can be matched to its approval;
- the error code, for refusals and failures.

Events never carry the arguments or Tahiti's error text. Tools do not see
their run, so the lifecycle Guard (ADR-039) wraps the run's event emitter
and stamps the run ID on `tahiti.*` events that lack one. It keeps any
decorator the caller set.

## Consequences

An agent can run operator-approved programs and use its workspace through
PetalFlow's governance. A model cannot widen what it may run, where it may
write, or which sandbox and identity it acts as. Missing policy, a replayed
approval, and a denied command all stop before Tahiti.

Exec results come back only through files until a later ADR defines
streaming output.

An allowed program can still run code the agent controls. For example,
`cargo build` runs build scripts the agent may have just written with
`write_file`. That is why such tools, and every tool once workspace writes
are enabled, need `interpreter: true`. That code runs inside the sandbox,
which is the isolation boundary. The allowlist, subcommands, and denied options limit which entry
points the model can use, not what code those entry points run.

Operators who need more should do one or more of these:
- require approval for `exec` through classified policy;
- allow narrow programs or fixed wrapper scripts;
- restrict subcommands.
