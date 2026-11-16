# Persistent manager state and leases

The `tahiti-manager` crate owns the durable sandbox lifecycle and lease boundary.
Every mutation is authorized with the immutable tenant, workspace, and run from
`AuthorizationContext`, plus the currently active lease identifier. The manager
returns the same unavailable response for absent and cross-workspace records and
never includes identifiers in errors or debug-formatted audit data.

An acquisition creates a `pending` sandbox record with one active lease. Renew
extends expiry from the current trusted clock, release makes the lease stale,
and an expiry sweep durably marks every lease whose deadline is at or before the
clock value. A released or expired sandbox may receive a new, globally unused
lease identifier. Old lease identifiers cannot mutate replacement records.

The file store bounds snapshots to 1 MiB, decodes a closed versioned schema, and
atomically replaces the previous snapshot only after flushing the new file. A
malformed, oversized, unknown-version, or unavailable state fails closed. The
state file is created with owner-only permissions on Unix. The parent directory
is trusted deployment configuration and must be writable only by the Tahiti
service identity. Rollback protection and multi-process leader coordination are
intentionally outside this single-manager boundary.

Lifecycle tests use `FakeClock`; production callers use `SystemClock`. Reproduce
the focused positive and security-negative suite with:

```sh
cargo test -p tahiti-manager --all-targets
./tests/manager_state_contract.sh
```
