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

## Idempotent acquisition

Sandbox acquisition accepts an explicit `Idempotency-Key` of 1–128 ASCII
letters, digits, dots, underscores, or hyphens. The durable key namespace is
the authenticated tenant and workspace; the recorded request remains bound to
the authenticated run. The fingerprint includes lease ID, complete validated
sandbox specification, and lease duration.

An exact replay returns the originally recorded lease, even if its lifecycle
subsequently becomes terminal. A resource conflict is also a durable terminal
outcome, so changing resource state does not change the response to a retry.
Reusing a retained key with a different request or run returns conflict. The
same key can be used independently by another tenant or workspace.

Records are retained for 24 hours from the first completed attempt. At the
retention boundary the key becomes a new request; normal lease-ID and active
sandbox conflict rules still apply. Every replay requires a currently valid
verified credential. A cached `AuthorizationContext` cannot replay a result at
or after its credential expiry.

Lifecycle tests use `FakeClock`; production callers use `SystemClock`. Reproduce
the focused positive and security-negative suite with:

```sh
cargo test -p tahiti-manager --all-targets
./tests/manager_state_contract.sh
```
