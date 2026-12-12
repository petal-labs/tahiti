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

You can update `identities`, per-identity `egress` rules, `egress.upstream_tls`, `egress.roots`, and `allowed_images` while `tahiti` runs:

1. Update `config.json` (or `ConfigMap/tahiti-config`) and/or the mounted `egress.roots` Secret (`tahiti-egress-roots`).
2. Send `SIGHUP`:

```sh
kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
```

3. Check the structured JSON log to confirm reload succeeded.

Active leases are not interrupted. If validation fails (including a missing, empty, oversized, or malformed `egress.roots` file), `tahiti` rejects the change and keeps the previous policy and trust store.

### Egress Upstream Hybrid PQC Telemetry and Classical Fallback

By default, the egress proxy offers hybrid post-quantum key exchange (`X25519MLKEM768`) on every upstream TLS 1.3 connection (`egress.upstream_tls.kx = "hybrid"`). Hybrid key exchange adds ~1.2 KiB to the TLS `ClientHello`, which can cause legacy WAFs or middleboxes to reset or time out the connection within the 5-second `REQUEST_TIMEOUT`.

Every upstream connection attempt is recorded in `egress.jsonl` (`egress.audit`):

- Successful upstream handshakes write `decision: "upstream_connected"` with `upstream_tls.kx_policy`, `upstream_tls.override_applied`, and `upstream_tls.negotiated_kx_group` (for example `"X25519MLKEM768"` or `"X25519"`).
- Failed upstream handshakes write `decision: "upstream_failed"` with `upstream_tls.negotiated_kx_group: null` and `upstream_tls.failure_reason`:
  - `"hybrid_handshake_failed"` — TLS handshake timed out, was reset/closed by the peer, or received a TLS alert while `hybrid` was active (candidate for a per-destination `classical` override).
  - `"tls_handshake_failed"` — certificate verification failure, protocol mismatch, or failure with `classical` already active.
  - `"connect_failed"` — TCP connect to the pinned address failed or timed out.

Tahiti does **not** automatically retry failed hybrid handshakes with `classical` key exchange, preventing active network attackers from silently forcing a harvest-now-decrypt-later downgrade. To isolate a single legacy destination without weakening cluster-internal PQC or other destinations:

1. Identify affected destinations in `egress.jsonl`:
   ```sh
   jq 'select(.decision == "upstream_failed" and .upstream_tls.failure_reason == "hybrid_handshake_failed") | {destination, upstream_tls}' /var/lib/tahiti/egress.jsonl
   ```
2. Add a narrow per-destination override under `egress.upstream_tls.overrides` in `config.json`:
   ```json
   "upstream_tls": {
     "kx": "hybrid",
     "overrides": [
       { "host": "legacy-waf.example.com", "ports": [443], "kx": "classical" }
     ]
   }
   ```
3. Reload policy live with `SIGHUP` (no restart required).
4. Verify subsequent `upstream_connected` records for that destination show `upstream_tls.override_applied: true` and a classical `negotiated_kx_group` while other destinations continue negotiating `"X25519MLKEM768"`.

### Rotate TLS Certificates

1. Replace the mounted server TLS secret (`server.crt`, `server.key`, or `client-ca.crt`; legacy raw-manifest installs using `tls.crt` / `tls.key` remain supported by `deploy/service/install-service.sh`).
2. Restart the `tahiti` deployment:

```sh
kubectl -n tahiti-system rollout restart deployment/tahiti
```

The in-process egress proxy rotates its internal leaf certificate automatically every 5 minutes (`PROXY_ROTATION_INTERVAL` = `300 s` in [`crates/tahiti/src/startup.rs`](../crates/tahiti/src/startup.rs)). Per-lease guest channel certificates expire with each lease.

### Guest Image OpenSSL 3.0 Limitation

Tahiti's guest container images (`deploy/images/guest/Containerfile`, `deploy/images/egress-probe/Containerfile`, and `deploy/images/guest-conformance/Containerfile`) are based on `debian:bookworm-slim`, which ships the OpenSSL 3.0 series and does **not** offer hybrid post-quantum key exchange (`X25519MLKEM768`).

- **Why internet egress is still PQ-protected today:** The guest connects to `tahiti-egress` through the local `tahiti-guest` forwarder over Tahiti's TLS 1.3 hybrid mTLS channel, and `tahiti-egress` terminates the guest's inner TLS session and re-originates a fresh TLS 1.3 hybrid (`X25519MLKEM768`) connection to the public destination (`crates/tahiti-egress/src/proxy.rs`). Because the proxy intercepts and re-originates TLS, a guest tool's own key-exchange offer never reaches the external destination.
- **When this matters:** If end-to-end post-quantum key exchange directly from inside a guest without proxy TLS interception is ever required, guest base images must migrate to OpenSSL 3.5+ (or a `rustls`/`aws-lc-rs`/BoringSSL runtime) **and** the egress proxy policy would require an explicit, audited non-intercepting tunnel mode.

### Refresh Egress Upstream CA Roots

Public internet sites are rotating CA chains ahead of browser and OS root-program changes (including Chrome's 2027-03-15 P-256 CA cutoff). This procedure covers **public** CA chains verified by the egress proxy on upstream connections; Tahiti's own ephemeral internal CAs (guest-channel CA and per-lease interception CAs) never chain to a public root and are unaffected.

**Freshness policy:** Keep the egress upstream CA bundle no older than **30 days** (matching the 30-day release scan age; `MAX_TRUST_BUNDLE_AGE_DAYS = 30`). Refresh weekly on a 7-day cadence so unexpected CA additions or removals propagate well ahead of the 30-day ceiling.

**Recommended method (Secret mount + `SIGHUP`, zero downtime and preserves image attestation):**

The Helm chart mounts `Secret/tahiti-egress-roots` at `/etc/tahiti-egress/roots.pem` (`egress.roots`). Because `tahiti` reloads `egress.roots` atomically on `SIGHUP`, refreshing this Secret never interrupts active leases and never changes the digest-pinned control-plane container image (preserving Key Vault / release image attestation):

1. Run a weekly cluster `CronJob` (or GitOps sync) that fetches a verified public CA bundle (such as the Mozilla CA bundle), validates PEM syntax and non-zero root count, updates `Secret/tahiti-egress-roots` (`roots.pem`), waits for kubelet Secret projection, and triggers `SIGHUP`:
   ```sh
   kubectl -n tahiti-system create secret generic tahiti-egress-roots \
     --from-file=roots.pem=/path/to/verified-cacert.pem \
     --dry-run=client -o yaml | kubectl apply -f -
   # After kubelet projects the updated Secret into /etc/tahiti-egress/roots.pem:
   kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1
   ```
2. Restrict RBAC write access to `Secret/tahiti-egress-roots` to the refresh automation and cluster security admins only, and keep Kubernetes audit logging enabled on Secret mutations (adding roots broadens upstream TLS trust).

**Base-image freshness check (for image-embedded `/etc/ssl/certs/ca-certificates.crt`):**

Deployments pointing `egress.roots` at the distroless image's `/etc/ssl/certs/ca-certificates.crt` do not pick up OS root updates until the pinned `gcr.io/distroless/cc-debian12:nonroot@sha256:...` digest in `deploy/images/tahiti/Containerfile` is rebuilt. `.github/workflows/base-image-freshness.yml` runs weekly (`cron: '0 6 * * 1'`) to detect upstream distroless updates and fail if the pinned base image ages past 30 days, so every digest update flows through a reviewed PR, full CI, and release re-attestation without breaking Key Vault trust policies.

**Monitoring and alerting on trust-bundle age:**

- On startup and every `SIGHUP` reload, `tahiti` emits a non-sensitive structured JSON log event (`"egress upstream CA trust bundle active"`) containing `root_count`, `newest_root_not_before_unix_seconds`, and `bundle_age_days`, plus a `WARN` log whenever `bundle_age_days > 30`.
- `tahiti doctor --config /etc/tahiti/config.json --json` reports `root_count`, `bundle_age_days`, and `newest notBefore` in the `egress` check, returning `warn` past 30 days and `fail` if the bundle is unreadable or malformed.
- Alert if `bundle_age_days > 30` or if `SIGHUP` logs `"rejected runtime policy reload"`.

**Emergency override:**

If a critical public upstream rotates to a newly issued root before the next weekly refresh:

1. Obtain the verified root PEM from the CA's official repository and append it to the current verified bundle (keeping the file under 1 MiB).
2. Update `Secret/tahiti-egress-roots` through your audited change path and send `SIGHUP` (`kubectl -n tahiti-system exec deployment/tahiti -- kill -HUP 1`).
3. Confirm the reload log shows the incremented `root_count` and `bundle_age_days: 0`; if the file was malformed, `tahiti` rejects it fail-closed and retains the previous bundle.
4. Remove the ad-hoc addition once the root lands in the standard upstream bundle.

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
