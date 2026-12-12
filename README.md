# Tahiti

Tahiti is a secure, cloud-agnostic Rust sandbox for AI agents on Kubernetes and Kata Containers. It runs untrusted code in isolated virtual machines with deny-by-default networking, short-lived leases, and fail-closed audit logs.

Teams use Tahiti where container isolation is not enough:

- **Healthcare and Life Sciences:** Run zero-egress analysis over clinical FHIR records, screen clinical trial cohorts, run reproducible R/Python biostatistics scripts, or execute pinned clinical decision support rules without exposing patient data.
- **Financial Services:** Execute generated quantitative, fraud, and reconciliation code over sensitive ledger data inside isolated VMs with no outbound internet access.
- **Software Engineering and Enterprise AI:** Run autonomous coding agents (such as Claude Code, Codex, or OpenCode) or untrusted build and test suites without exposing host credentials or internal networks.

## Key Features

- **VM isolation:** Runs production sandboxes in Kata Containers VMs (`kata-qemu`), never in plain containers.
- **Authenticated identity:** Requires TLS 1.3 mutual TLS and maps each client SPIFFE URI to a fixed `(tenant, workspace, run)` context.
- **Exclusive leases:** Enforces single-writer ownership with idempotent create/release, lease renewal, and automatic cleanup of expired sandboxes.
- **Bounded execution and confined files:** Protocol `v1.9.0` runs direct `argv` commands (no shell) and returns bounded `stdout`, `stderr`, exit code, and termination state. File operations stay inside `/workspace` and check SHA-256 digests on atomic writes.
- **Deny-by-default egress:** Blocks all sandbox outbound traffic at the node `nftables` layer. Routes allowlisted hosts through a lease-bound, SSRF-safe egress proxy.
- **Simple operations:** Includes a 5-minute local setup (`./scripts/dev-up.sh`), preflight checks (`tahiti doctor`), a cloud-agnostic Helm chart (`deploy/helm/tahiti/`), and zero-downtime `SIGHUP` policy reloads.

## Quickstart

Start locally with no cloud credentials:

```sh
./scripts/dev-up.sh
cargo test -p tahiti --test guest_data_plane
```

Check configuration or cluster readiness:

```sh
tahiti doctor --config /etc/tahiti/config.json --offline
tahiti doctor --config /etc/tahiti/config.json --json
```

Deploy to Kubernetes with Helm:

```sh
helm upgrade --install tahiti deploy/helm/tahiti \
  --namespace tahiti-system \
  -f my-values.yaml
```

Read [`docs/quickstart.md`](docs/quickstart.md) for step-by-step instructions.

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `tahiti` | Control-plane daemon, `tahiti doctor`, digest-pinned `allowed_images`, structured JSON logs, and `SIGHUP` reload |
| `tahiti-protocol` | Versioned OpenAPI 3.0.3 models and strict closed JSON validation (`protocol/openapi.yaml`, `v1.9.0`) |
| `tahiti-auth` | Mutual TLS SPIFFE identity binding and immutable `AuthorizationContext` |
| `tahiti-driver` | Runtime-neutral `SandboxDriver` trait and deterministic test fake |
| `tahiti-driver-k8s` | Hardened Kubernetes Agent Sandbox driver pinned to Kata Containers |
| `tahiti-manager` | Exclusive lease ownership, idempotency, lock fencing, and orphan reaping |
| `tahiti-guest-channel` | Per-lease mTLS channel and unprivileged `tahiti-guest` helper (`argv` exec, budgets, confined file I/O) |
| `tahiti-egress` | Lease-authenticated, SSRF-safe outbound egress proxy and `tahiti-egress-probe` |
| `tahiti-tls` | Centralized TLS 1.3-only rustls configuration, 256-bit internal cipher policy, key-exchange policy, and pinned `rcgen` key generation |
| `tahiti-workspace` | Pluggable encrypted workspace volume ownership and attachment boundary |

## Companion Repositories

Protocol clients and optional extensions live in separate repositories under `petal-labs`:

- **Protocol clients:** `tahiti-client-rust`, `tahiti-client-go` (includes PetalFlow integration), `tahiti-client-ts`, `tahiti-client-python`
- **Optional extensions:** `tahiti-browser` (isolated Chromium broker), `tahiti-azure` (Azure Key Vault, Blob, and Disk CSI adapters)

## Documentation

| Document | Contents |
| --- | --- |
| [`docs/quickstart.md`](docs/quickstart.md) | 5-minute local setup, `tahiti doctor`, Helm deploy, and `SIGHUP` reload |
| [`docs/architecture.md`](docs/architecture.md) | System architecture, request flow, crates, and protocol `v1.9.0` summary |
| [`docs/configuration.md`](docs/configuration.md) | Complete `config.json` schema, reload rules, and built-in limits |
| [`docs/deployment.md`](docs/deployment.md) | Cloud-agnostic Kubernetes + Kata setup, node `nftables`, admission, and verification |
| [`docs/operations.md`](docs/operations.md) | Health checks, logs, audit streams, certificate rotation, and fault recovery |
| [`docs/security.md`](docs/security.md) | Threat model, enforced security invariants, deterministic gates, and residual risks |
| [`docs/development.md`](docs/development.md) | Local tooling, workspace checks, contract scripts, and security exit gates |
| [`protocol/README.md`](protocol/README.md) | OpenAPI contract and shared golden conformance fixtures |

## Contributing, Security, and License

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/development.md`](docs/development.md) before opening a pull request.
- Follow [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all community spaces.
- Report security issues privately as described in [`SECURITY.md`](SECURITY.md).
- Tahiti is licensed under the MIT License. See [`LICENSE`](LICENSE).
