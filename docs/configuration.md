# Configuration Reference

`tahiti --config <path>` reads one JSON configuration file of at most 4 MiB (`version: 1`). Every required field has no default. Tahiti rejects unknown fields, relative paths, duplicate paths, and out-of-bounds values, and refuses to start.

See [`deploy/service/config.example.json`](../deploy/service/config.example.json) for a complete example.

## Secure Defaults

Components grant no access until configured:

- **Egress:** Without `egress` settings and per-identity rules, sandboxes have no outbound network access.
- **Images:** When `allowed_images` is set, only listed SHA-256 digest-pinned images can start.
- **Operators:** Without `operators`, Tahiti serves no operator endpoints.
- **Runtime:** Production always uses Kata Containers (`kata-qemu`). No configuration field selects a weaker runtime.
- **TLS & Cryptography:** Every endpoint requires TLS 1.3 via `tahiti-tls` (`aws-lc-rs`) with hybrid `X25519MLKEM768` key exchange preferred by default, 256-bit AEAD suites on internal mTLS links, pinned `ECDSA-P384` ephemeral keys, and no silent classical downgrade on upstream handshake failure.

## Service

### Top-Level Fields

| Field | Required | Bounds and Rules |
| --- | --- | --- |
| `version` | Yes | Must be `1`. |
| `listen` | Yes | Socket address for the control-plane API, such as `0.0.0.0:8443`. |
| `tls.certificate_chain` | Yes | Absolute path to the server TLS 1.3 PEM certificate chain. |
| `tls.private_key` | Yes | Absolute path to the server TLS 1.3 PEM private key. |
| `tls.client_ca` | Yes | Absolute path to the PEM CA that signs workload and operator client certificates. |
| `identities` | Yes | `1` to `10,000` workload bindings (`principal`, `tenant`, `workspace`, `run`, optional `egress`). Principals must be unique SPIFFE URIs. |
| `allowed_images` | No | `1` to `256` digest-pinned image references (`repo@sha256:<64 lowercase hex>`), up to 512 bytes each. Mutable tags are rejected. |
| `leases.duration_ms` | Yes | `1,000` ms (1 s) to `86,400,000` ms (24 h). Suggested: `900000` (15 min). |
| `reconcile.interval_ms` | Yes | `100` ms to `60,000` ms. Suggested: `5000` (5 s). |
| `state.path` | Yes | Absolute path to the JSON lease state file (up to 1 MiB). Tahiti holds an exclusive lock on the sibling `.lock` file. |
| `audit.control` | Yes | Absolute path to the append-only control-plane JSONL audit log. |
| `audit.lifecycle` | Yes | Absolute path to the append-only lease lifecycle JSONL audit log. |
| `audit.exec` | Yes | Absolute path to the append-only command execution JSONL audit log. |
| `audit.files` | Yes | Absolute path to the append-only file write and directory JSONL audit log. |
| `audit.runtime` | Yes | Absolute path to the append-only runtime decision JSONL audit log. |
| `audit.reference_key` | Yes | Absolute path to the HMAC reference key file (`32` to `4,096` raw bytes). Keys path references in `audit.files`. |
| `kubernetes.namespace` | Yes | Target Kubernetes namespace for sandbox pods (valid DNS label). |
| `egress` | No | In-process egress proxy settings (`listen`, `roots`, `audit`, optional `upstream_tls`). Required if any identity lists `egress` rules. Needs `TAHITI_POD_IP` in the environment. |
| `operators` | No | Operator management settings (`audit` log path and `identities` list). |

### Egress Upstream TLS (`egress.upstream_tls`)

Controls post-quantum hybrid key exchange on the egress proxy's upstream leg to public internet destinations without affecting TLS 1.3 enforcement or cluster-internal mTLS endpoints:

| Field | Required | Rules |
| --- | --- | --- |
| `kx` | No | `"hybrid"` (default, prefers `X25519MLKEM768`) or `"classical"` (restricts upstream key exchange to classical groups without ML-KEM). Unknown values are rejected. |
| `overrides` | No | `0` to `256` per-destination overrides of `{ "host": "<exact-or-*.suffix>", "ports": [443], "kx": "hybrid" \| "classical" }`. `ports` is optional (`1` to `16` non-zero ports when present; matches any port when omitted). IP literals and duplicate overlapping rules are rejected. |

Precedence: exact host + port → exact host (any port) → longest wildcard suffix + port → longest wildcard suffix (any port) → `egress.upstream_tls.kx` default.

### Identity Egress Rules (`identities[].egress`)

Each workload binding may include `0` to `32` allow rules (`256` rules total across all bindings):

| Field | Rules |
| --- | --- |
| `host` | Exact hostname (such as `api.example.com`) or wildcard suffix (`*.example.com`). IP literals are rejected. |
| `ports` | `1` to `16` non-zero TCP ports (such as `[443]`). |

Rules apply only to that binding's `(tenant, workspace, run)` and only when the sandbox requests scope `network.egress`.

### Operator Bindings (`operators`)

| Field | Rules |
| --- | --- |
| `operators.audit` | Distinct append-only JSONL file for operator commands. |
| `operators.identities` | `1` to `64` bindings of `{ "principal": "<spiffe-uri>", "tenants": ["..."] }`. Up to `1,024` unique tenants per operator. An operator principal cannot also be a workload principal. |

### Path Rules

Every file path in `config.json` must be:

- Absolute (starts with `/`).
- Clean (no `.` or `..` components).
- At most `1,024` bytes.
- Unique (no two fields may point to the same file).

## Live Reload (`SIGHUP`)

Tahiti reloads these sections atomically on `SIGHUP` without dropping active leases:

- `identities` (including per-identity `egress` rules)
- `allowed_images`
- `egress.upstream_tls` (default `kx` and per-destination `overrides`)
- `egress.roots` (PEM CA bundle up to 1 MiB; malformed or empty bundles are rejected fail-closed, keeping the previous trust store intact, and non-sensitive `root_count` / `newest_root_not_before_unix_seconds` / `bundle_age_days` metadata is logged)

Other fields (`listen`, `tls`, `state`, `audit`, `kubernetes`, `operators`) require a service restart. If the updated file fails validation, Tahiti logs a structured error and keeps the previous policy.

## Built-In Service and Protocol Limits

These limits are fixed in code and cannot be raised by workloads:

| Limit | Value |
| --- | --- |
| Concurrent control-plane connections | `256` (one request per connection) |
| TLS handshake timeout | `10 s` |
| HTTP header read timeout | `10 s` |
| Full request timeout (covers v1.9 `execSandbox`) | `330 s` |
| Control-plane JSON request/response body | `65,536` bytes |
| File write payload (`writeFile`) | `16 MiB` (`16,777,216` bytes) |
| File read chunk (`readFile`) | `32,768` bytes |
| Directory list entries (`listFiles`) | `1,000` entries |
| Exec inline `stdout` / `stderr` cap (v1.9) | `16,384` raw bytes per stream |
| Exec timeout ceiling (`timeout_ms`) | `300,000` ms (5 min) |
| Active concurrent execs | `64` |
| Reaps per reconciliation pass | `32` |
| Idempotency key length / retention | `128` bytes / `24 hours` |
| Egress proxy connections | `256` concurrent |
| Egress DNS resolve timeout / max IPs | `2 s` / `32` addresses |
| Egress redirects | `10` hops (each hop re-checked) |
| Egress default per-workspace quota | `1,000` requests/hour, `1 GiB`/hour, `16` tunnels, `10 min`/tunnel |
| Guest local forwarder (`127.0.0.1:3128`) | `64` connections, `5 s` forward timeout |
| Guest mTLS bundle / interception CA ceilings (`tahiti-tls`) | `65,536` bytes (`64 KiB`) guest bundle; `16,384` bytes (`16 KiB`) interception CA (ML-DSA-65/87 ready) |
| Egress upstream CA bundle (`egress.roots`) | `1 MiB` maximum PEM file; `30`-day freshness warning threshold (`MAX_TRUST_BUNDLE_AGE_DAYS`) |
| Sandbox pod resources (fixed by driver) | Requests: `100m` CPU, `128 MiB` RAM; Limits: `1` CPU, `1 GiB` RAM; `/workspace`: `1 GiB`; `/tmp`: `256 MiB` |
