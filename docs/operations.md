# Operations and Recovery

Use this runbook for daily operation, live policy updates, monitoring, and fault recovery on a Tahiti cluster.

## Routine Operations

### Check Health and Readiness

Run `tahiti doctor` before and after any cluster or configuration change:

```sh
tahiti doctor --config /etc/tahiti/config.json --json
```

`tahiti doctor` exits `0` when all checks pass and `1` when any check fails.

### Read Structured Logs and Audit Streams

The `tahiti` binary writes structured JSON logs to `stderr` using `tracing`. Control verbosity with `RUST_LOG` (default: `info`).

Security decisions also write to separate append-only, owner-only JSONL audit files configured in `config.json`:

- `audit.control` — API authentication and authorization decisions.
- `audit.lifecycle` — Lease grants, renewals, releases, and orphan reaps.
- `audit.exec` — Command executions and outcomes (no stdout/stderr payload).
- `audit.files` — File writes and directory creations (uses HMAC-keyed path references, never raw paths).
- `audit.runtime` — Kata runtime admission checks before sandbox creation.
- `egress.audit` — Egress proxy allow and deny decisions (when egress is enabled).
- `operators.audit` — Operator management commands (when operators are enabled).

Forward these files with your standard cluster log shipper (for example, Fluent Bit, Vector, or OpenTelemetry Collector).

### Reload Policy Without Downtime

You can update `identities`, per-identity `egress` rules, and `allowed_images` while `tahiti` runs:

1. Update `config.json` (or `ConfigMap/tahiti-config`).
2. Send `SIGHUP`:

```sh
kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
```

3. Check the structured JSON log to confirm reload succeeded.

Active leases are not interrupted. If validation fails, `tahiti` rejects the change and keeps the previous policy.

### Rotate TLS Certificates

1. Replace the mounted server TLS secret (`tls.crt`, `tls.key`) or `client-ca.crt`.
2. Restart the `tahiti` deployment:

```sh
kubectl -n tahiti-system rollout restart deployment/tahiti
```

The in-process egress proxy rotates its internal leaf certificate automatically every 5 minutes (`PROXY_ROTATION_INTERVAL`). Per-lease guest channel certificates expire with each lease.

## Fault Recovery

Tahiti fails closed on every boundary. Use the procedures below when a fault occurs.

### Control-Plane Crash or Restart

1. The new `tahiti` process acquires the exclusive `flock` on `<state.path>.lock`.
2. It loads `state.path` and checks that no rollback occurred (`StateRolledBack`).
3. Background reconciliation runs every `reconcile.interval_ms` (default: `5000` ms) and destroys sandboxes whose leases expired while the service was down.
4. No expired sandbox continues running. A sandbox ID stays reserved until cleanup succeeds.

### Refused Lease State (`StateRolledBack` or Lock Contention)

Tahiti refuses to start if:

- Another `tahiti` process already holds the `.lock` file.
- The state file is corrupted, oversized (> 1 MiB), or older than its rollback anchor (`StateRolledBack`).

Recovery steps:

1. Verify that only one `tahiti` replica is running against the state volume (`replicas: 1`).
2. Inspect the state volume and backup history to confirm no stale snapshot was restored.
3. Reconcile any stranded sandboxes in the sandbox namespace before bringing up a clean state file.

### Sandbox Node Loss

If a sandbox node crashes or loses network connectivity:

1. Data-plane calls to sandboxes on that node fail with transport or timeout errors.
2. When leases expire (or clients call `releaseSandbox`), the reconciler deletes the stranded `Sandbox` resources in Kubernetes.
3. Clients can create a fresh sandbox with a new idempotency key on healthy nodes.

### Audit Storage Full or Unwritable

Tahiti writes audit records before performing mutating actions (fail-closed audit). If an audit file cannot be written, Tahiti refuses affected requests.

Recovery steps:

1. Free disk space or rotate old audit logs safely after shipping them off-node.
2. Confirm file ownership and `0600` permissions on every audit path.
3. Run `tahiti doctor --config /etc/tahiti/config.json --offline` to confirm write readiness.

### Node `nftables` Drift

Each sandbox node runs `tahiti-sandbox-deny-check.timer` to detect ruleset drift.

If the check fails or a node loses its `tahiti.dev/network-baseline=v1` label:

1. Cordon and drain the node so new sandboxes do not schedule there.
2. Re-apply and verify the ruleset:

```sh
sudo ./deploy/node/install-sandbox-deny.sh \
  --manager <system-node-pod-cidr> \
  --proxy <system-node-pod-cidr>:8444
sudo ./deploy/node/verify-sandbox-deny.sh
```

3. Re-label and uncordon the node after verification passes.
