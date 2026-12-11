# Tahiti

Tahiti is a cloud-agnostic, high-assurance Rust sandbox service for AI agents. It runs untrusted code in isolated Kata Containers VMs on Kubernetes.

## Features

- **VM isolation:** Runs every production sandbox in a Kata Containers VM (`kata-qemu`), never in a plain container.
- **Mutual TLS and SPIFFE identity:** Authenticates every client over TLS 1.3 and maps its SPIFFE URI to an immutable `(tenant, workspace, run)` context.
- **Exclusive leases:** Enforces single-writer ownership with idempotent create/release, lease renewal, and orphan reaping.
- **Bounded execution and confined files:** Protocol `v1.9.0` runs direct `argv` commands (no shell) and returns bounded `stdout`, `stderr`, exit code, and termination reason. File operations confine paths to `/workspace` and verify SHA-256 digests on atomic writes.
- **Deny-all network and egress proxy:** Blocks all sandbox outbound traffic at the node `nftables` layer. Routes allowlisted destinations through an SSRF-safe, lease-bound egress proxy.
- **Zero-downtime policy reload:** Sends `SIGHUP` to reload workload identities, digest-pinned `allowed_images`, and egress rules without dropping active leases.
- **Simple operations:** Includes a 5-minute local setup (`./scripts/dev-up.sh`), preflight checks (`tahiti doctor`), and a cloud-agnostic Helm chart (`deploy/helm/tahiti/`).

## Quickstart

Run Tahiti locally without cloud credentials:

```sh
./scripts/dev-up.sh
cargo test -p tahiti --test guest_data_plane
```

Check a configuration or live cluster:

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
| `tahiti` | Control-plane daemon (`tahiti --config <path>`), `tahiti doctor`, digest-pinned `allowed_images`, structured JSON logs, and `SIGHUP` reload |
| `tahiti-protocol` | Versioned OpenAPI 3.0.3 models and strict closed JSON validation (`protocol/openapi.yaml`, `v1.9.0`) |
| `tahiti-auth` | Mutual TLS SPIFFE workload identity and immutable `AuthorizationContext` |
| `tahiti-driver` | Runtime-neutral `SandboxDriver` trait and deterministic test fake |
| `tahiti-driver-k8s` | Hardened Kubernetes Agent Sandbox driver (Kata Containers production default) |
| `tahiti-manager` | Exclusive lease ownership, idempotency, file lock fencing, and orphan reaping |
| `tahiti-guest-channel` | Per-lease mTLS channel and unprivileged `tahiti-guest` binary (`argv` exec, budgets, confined reads, atomic writes) |
| `tahiti-egress` | Lease-authenticated, SSRF-safe outbound egress proxy and `tahiti-egress-probe` |
| `tahiti-workspace` | Pluggable encrypted workspace volume ownership and attachment boundary |

## Companion Repositories

Protocol clients and optional extensions live in separate repositories under `petal-labs`:

- **Protocol clients** (tested against `protocol/openapi.yaml` and `protocol/fixtures/http/`):
  - `petal-labs/tahiti-client-rust`
  - `petal-labs/tahiti-client-go` (includes PetalFlow integration)
  - `petal-labs/tahiti-client-ts`
  - `petal-labs/tahiti-client-python`
- **Optional extensions:**
  - `petal-labs/tahiti-browser` — isolated Chromium broker
  - `petal-labs/tahiti-azure` — Azure Key Vault, Blob, and Disk CSI adapters

## Documentation

| Document | Contents |
| --- | --- |
| [`docs/quickstart.md`](docs/quickstart.md) | 5-minute local setup, `tahiti doctor`, Helm deploy, and `SIGHUP` reload |
| [`docs/architecture.md`](docs/architecture.md) | System architecture, request flow, crates, and protocol `v1.9.0` summary |
| [`docs/configuration.md`](docs/configuration.md) | Complete `config.json` schema, reload rules, and built-in limits |
| [`docs/deployment.md`](docs/deployment.md) | Cloud-agnostic Kubernetes + Kata setup, node `nftables`, admission, and verification |
| [`docs/operations.md`](docs/operations.md) | Health checks, logs, audit streams, certificate rotation, and fault recovery |
| [`docs/security.md`](docs/security.md) | Threat model, enforced security invariants, deterministic gates, and residual risks |
| [`protocol/README.md`](protocol/README.md) | OpenAPI contract and shared golden conformance fixtures |

## Development Checks

Install Rustup (reads `rust-toolchain.toml`), Go (reads `.go-version`), and `cargo-deny`:

```sh
cargo install cargo-deny --version 0.20.2 --locked
git clone https://github.com/RustSec/advisory-db.git .advisory-db/advisory-db-3157b0e258782691
git -C .advisory-db/advisory-db-3157b0e258782691 checkout 02e2517f457a359fc6d3440ea4560c8ea188fee8
cargo fetch --locked
cargo fetch --manifest-path tests/fixtures/vulnerable/Cargo.toml --locked
```

Run the workspace checks and contract gates:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo build --workspace --all-targets --all-features
./scripts/check-unsafe.sh
cargo deny --offline --locked --all-features check advisories bans licenses sources
./tests/bootstrap_contract.sh
./scripts/test-bootstrap-gates.sh
./tests/repository_policy_contract.sh
./tests/protocol_schema_contract.sh
./tests/auth_policy_contract.sh
./tests/sandbox_driver_contract.sh
./tests/manager_state_contract.sh
./tests/kubernetes_driver_contract.sh
./tests/guest_channel_contract.sh
./tests/egress_proxy_contract.sh
./tests/network_baseline_contract.sh
./tests/control_plane_contract.sh
./tests/guest_delivery_contract.sh
./tests/guest_egress_contract.sh
./tests/admission_policy_contract.sh
./tests/helm_chart_contract.sh
(cd tests/admission && go vet ./... && go test ./...)
./tests/phase1_exit_gate_contract.sh
./scripts/verify-phase1-gate.sh
./tests/phase2_exit_gate_contract.sh
TAHITI_QUOTA_DIR=<small tmpfs> ./scripts/verify-phase2-gate.sh  # Linux only
./tests/phase3_exit_gate_contract.sh
./scripts/verify-phase3-gate.sh  # Linux, root or passwordless sudo
./scripts/test-security-gates.sh unsafe
./scripts/test-security-gates.sh dependency
```

## Contributing and Security

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.
- Follow [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all community spaces.
- Report security issues privately as described in [`SECURITY.md`](SECURITY.md).

## License

Tahiti is licensed under the MIT License. See [`LICENSE`](LICENSE).
