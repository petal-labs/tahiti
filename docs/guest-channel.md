# Authenticated guest channel

The `tahiti-guest-channel` crate connects the manager to the helper running in
each sandbox. ADR-012 records the channel design and ADR-013 the exec design.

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
bound to the lease. It passes each output chunk to a callback as it arrives and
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
| `TimedOut` | The deadline passed; the child was killed. |
| `OutputLimitExceeded` | The output budget was delivered exactly; the child was killed. |
| `invalid_request` error | Malformed argv, cwd, or limits, or a relative program path. |
| `forbidden` error | No exec scope, another sandbox, or an inactive or foreign lease. |
| `rejected` error | The guest refused the request: cwd outside the workspace or missing, a program that cannot start, or a guest without a workspace. |

Only the direct child is killed when a deadline or limit is reached. Killing
the whole process tree is a later change (TH-02.3).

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
