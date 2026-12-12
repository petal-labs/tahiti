# Security and Threat Model

Tahiti treats every sandbox guest as hostile. This document defines the assets Tahiti protects, the security invariants it enforces, how those invariants are tested, and the residual risks operators accept.

To report a security vulnerability, follow [`SECURITY.md`](../SECURITY.md).

## Assets and Trust Model

**Protected assets:**

- Tenant workspace files.
- Control-plane identity and TLS private keys.
- Audit log integrity.
- The host Linux kernel and cluster nodes.
- Other tenants' sandboxes and data.

**Attacker capabilities:**

- Full control over prompts, tool inputs, and agent outputs.
- Full control over guest processes and any code or packages inside the sandbox.
- Potential root access inside the Kata guest VM.

**Trusted components:**

- The Kubernetes API server and cluster administrators.
- The host Linux kernel, KVM, and Kata Containers hypervisor (`kata-qemu`).
- The authenticated caller (agent orchestrator holding a valid SPIFFE client certificate).
- The `tahiti` control-plane service and append-only audit storage.

## Enforced Security Invariants

| Security Invariant | Enforcement Mechanism | Verification |
| --- | --- | --- |
| **VM isolation (no plain containers)** | `tahiti-driver-k8s` pins `RuntimeClass/kata-qemu` with no production fallback. Pods run non-root (`UID 65532`), read-only root, all capabilities dropped, no host namespaces, no service-account token. | Phase 1 gate (`./scripts/verify-phase1-gate.sh`), Kata qualification (`./scripts/qualify-kata-profile.sh`). |
| **Strict namespace admission** | Kubernetes `ValidatingAdmissionPolicy` (`deploy/service/admission.yaml`) restricts the `tahiti` service account to hardened Kata `Sandbox` objects, the read-only checksum `Job`, and Tahiti's three exact `NetworkPolicy` objects. | Go admission suite (`cd tests/admission && go test ./...`), `./tests/admission_policy_contract.sh`, `./scripts/verify-default-install.sh`. |
| **Immutable workload identity** | TLS 1.3 mTLS maps one SPIFFE URI SAN to an immutable `AuthorizationContext` (`tenant`, `workspace`, `run`). Request schemas forbid identity fields (`deny_unknown_fields`). | `./tests/auth_policy_contract.sh`, `./tests/protocol_schema_contract.sh`. |
| **Exclusive lease fencing** | Every data-plane call requires an active `Tahiti-Lease-Id`. Expired, released, or foreign leases fail closed. Stranded sandboxes are reaped before an ID can be reused. | Phase 1 gate, `tahiti-manager` unit and concurrency tests, `./tests/manager_state_contract.sh`. |
| **Confined guest execution and files** | Per-lease mTLS channel to unprivileged `tahiti-guest`. Direct `argv` execution (no shell), bounded output (16 KiB inline in v1.9), timeouts, process-tree budgets, no-follow workspace path confinement, and atomic SHA-256 file writes. | Phase 2 gate (`./scripts/verify-phase2-gate.sh`), `./tests/guest_channel_contract.sh`, `./tests/guest_delivery_contract.sh`. |
| **Deny-all network and SSRF-safe egress** | Host-level `nftables` blocks all sandbox egress by default. Allowed traffic passes through `127.0.0.1:3128` to the lease-bound `tahiti-egress` proxy, which resolves DNS on the proxy side, blocks private/metadata/IP-literal targets, re-checks redirects, and enforces quotas. | Phase 3 gate (`./scripts/verify-phase3-gate.sh`), `./tests/network_baseline_contract.sh`, `./tests/egress_proxy_contract.sh`, `./tests/guest_egress_contract.sh`. |
| **Digest-pinned images** | `allowed_images` and the Helm chart require SHA-256 digests (`@sha256:<64 hex>`) and reject mutable tags. | `./tests/helm_chart_contract.sh`, `tahiti` config tests. |
| **Centralized TLS 1.3, hybrid PQC, and 256-bit internal suites** | All rustls configs and `rcgen` key pairs go through `tahiti-tls` on `aws-lc-rs` (`rustls >= 0.23.49`), preferring hybrid `X25519MLKEM768`, using explicit `builder_with_provider` / `builder_with_details` and `&[&rustls::version::TLS13]`. Internal/mTLS links allow only 256-bit TLS 1.3 cipher suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`). | `./tests/tls_policy_contract.sh`, `./scripts/check-tls-features.sh`, `tahiti-tls` policy tests, per-endpoint `X25519MLKEM768` and TLS 1.2 rejection tests. |
| **Fail-closed audit and no `unsafe` Rust** | Workspace forbids `unsafe` Rust (`unsafe_code = "forbid"`). Dependency policy blocks known advisories, yanked crates, and wildcards. Audit writes precede mutations and redact payloads. | `./scripts/check-unsafe.sh`, `cargo deny`, `./scripts/test-security-gates.sh`. |

## TLS and Cryptographic Policy (`tahiti-tls`)

Every TLS listener, client, and ephemeral key generator in this repository is routed through `crates/tahiti-tls`:

- **Approved cryptographic backend (`aws-lc-rs` + `rustls >= 0.23.49`):** Tahiti approves `aws-lc-rs` as its reviewed rustls, `rustls-webpki`, `tokio-rustls`, `rcgen`, and `kube` cryptographic backend, replacing `ring` (which is deprecated in `rustls >= 0.23.48` and has no ML-KEM support). `tahiti-tls` is the only crate that constructs a rustls `CryptoProvider`; all builders pass an explicit provider via `builder_with_provider` or `builder_with_details` and never rely on `with_safe_default_protocol_versions()`. At daemon and Kubernetes driver startup, `tahiti_tls::install_default_provider()` installs `aws-lc-rs` as the process default so `kube-client` negotiates hybrid `X25519MLKEM768` with modern API servers (including when writing `tahiti-guest-<hash>` Secrets). Direct `ring` usage (`ring::rand::SystemRandom` for lease IDs) is replaced by `tahiti_tls::fill_random`, removing `ring` completely from `Cargo.lock`.
- **Licensing and contract gate rationale:** `aws-lc-rs 1.20.0` (`ISC AND (Apache-2.0 OR ISC)`) and `aws-lc-sys 0.48.0` (`ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)`) are covered by the permissive licenses already allowed in `deny.toml`, verified by `cargo deny check advisories bans licenses sources`. `tests/guest_channel_contract.sh` and `tests/tls_policy_contract.sh` are updated to approve `aws-lc-rs`, reject `ring` and `tls12`, and preserve explicit TLS 1.3 verification.
- **TLS 1.3 only everywhere (including egress upstream):** All Tahiti endpoints—control plane, guest channel, guest-facing egress mTLS listener, egress TLS interception server, and egress upstream client—require TLS 1.3 explicitly. The egress upstream leg stays TLS 1.3 only by default; if a legacy public site ever requires TLS 1.2, that must be introduced as an explicit, audited per-destination option rather than enabled implicitly through Cargo features.
- **Cipher-suite policy:** Internal and mTLS endpoints (`TlsPolicy::INTERNAL`) restrict TLS 1.3 cipher suites to 256-bit suites (`TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`), excluding `TLS13_AES_128_GCM_SHA256` for CNSA 2.0 / Grover margin. Only the internet egress upstream leg (`TlsPolicy::upstream(...)`) retains `TLS13_AES_128_GCM_SHA256` as a lowest-priority fallback behind the 256-bit suites for compatibility with public servers.
- **Hybrid post-quantum key-exchange policy:** `KeyExchangePolicy::Hybrid` (default) places `X25519MLKEM768` first on every endpoint (control plane, guest channel, egress client/server, interception, and egress upstream), while falling back safely to TLS 1.3 + classical (`X25519` / `secp384r1`) during mixed-version rollouts with older `ring`-based peers. For legacy internet WAFs/middleboxes that drop large hybrid `ClientHello` records, operators can configure explicit, hot-reloadable `egress.upstream_tls.kx` and per-destination `egress.upstream_tls.overrides` (`"classical"`), which remove ML-KEM groups on the egress upstream leg only without downgrading TLS 1.3 or affecting internal endpoints. Tahiti intentionally performs no automatic classical retry on handshake failure so an active network attacker cannot trigger silent downgrades; every upstream handshake outcome, negotiated group, and override flag is recorded in `egress.jsonl`.
- **Pinned `rcgen` key algorithm (`PKCS_ECDSA_P384_SHA384`):** Every Tahiti-minted authority and leaf certificate—the 30-day in-memory guest-channel CA, 15-minute guest/manager/proxy/egress leaves, per-lease egress interception CA, and 15-minute minted interception leaves—is generated exclusively through `tahiti_tls::generate_key_pair()` using the single pinned constant `KEY_ALGORITHM` (`&rcgen::PKCS_ECDSA_P384_SHA384`), preventing `rcgen` upgrades or provider swaps from silently changing key types (enforced by `./tests/tls_policy_contract.sh` and X.509 OID inspection tests). `PKCS_ECDSA_P384_SHA384` aligns with December 2026 NSA/CNSA interim guidance against P-256 and `rustls 0.23.48+`'s P-384 reprioritization, while remaining compatible with `rustls`/`rustls-webpki` and Debian 12 / OpenSSL 3.0 guests. This pin is **crypto-agility, not post-quantum protection**: ECDSA of either curve size is quantum-vulnerable, whereas these ephemeral certificates live for minutes to 30 days and never chain to a public root, so harvest-now-decrypt-later exposure is governed by key exchange (`X25519MLKEM768`) rather than short-lived signatures. Initial/unstable ML-DSA support exists in `rustls 0.23.44+` (`aws-lc-rs`), `rustls-webpki 0.103.14+`, and `rcgen` (`aws_lc_rs_unstable`); API stabilization is tracked in `#218` and hardcoded bundle/authority size ceilings (`MAX_BUNDLE_BYTES`, `MAX_INTERCEPTION_AUTHORITY_BYTES`) in `#220`. Note also that Chrome's 2027-03-15 P-256 CA cutoff applies to public Chrome Root Store chains, not to Tahiti's private ephemeral CAs.
- **Egress upstream CA trust freshness:** Public internet destinations verified by the egress proxy rotate CA roots ahead of browser/OS root-program cutoffs (including Chrome's 2027-03-15 P-256 CA deadline); Tahiti's own ephemeral internal CAs are unaffected. Because the control-plane image (`gcr.io/distroless/cc-debian12:nonroot`) is digest-pinned, Tahiti keeps upstream roots fresh within a 30-day window (`MAX_TRUST_BUNDLE_AGE_DAYS = 30`) via two complementary controls: (1) mounting `egress.roots` from an access-controlled, audited Secret (`tahiti-egress-roots`) and reloading it atomically on `SIGHUP` without dropping active leases or changing the attested image digest (rejecting any empty, oversized, or malformed bundle fail-closed), and (2) a weekly scheduled base-image freshness check (`.github/workflows/base-image-freshness.yml`) so distroless digest bumps flow through reviewed PRs and release re-attestation. Startup, `SIGHUP` reloads, and `tahiti doctor` surface non-sensitive `root_count`, `newest_root_not_before_unix_seconds`, and `bundle_age_days` for operator alerting. Adding roots broadens upstream TLS trust, so write permissions to `egress.roots` must remain tightly restricted and audited.
- **Cluster PKI, `etcd` Secrets, and pod network:** New clusters initialized from `deploy/cluster/kubeadm.yaml` pin `encryptionAlgorithm: ECDSA-P384` (replacing kubeadm's implicit `RSA-2048` default) and follow Kubernetes' upstream post-quantum signature roadmap; live-cluster checks in `crates/tahiti-driver-k8s/tests/live_cluster.rs` verify the cluster CA curve/signature OID. Production clusters should enable `etcd` `EncryptionConfiguration` (`deploy/cluster/encryption-config.example.yaml`, KMS v2 or 256-bit `aesgcm`) so ephemeral `tahiti-guest-<hash>` Secrets holding guest TLS private keys are encrypted at rest. Because Flannel VXLAN is unencrypted by default, cross-node confidentiality relies on Tahiti's TLS 1.3 hybrid (`X25519MLKEM768`) mTLS on ports `7443`, `8443`, and `8444`. Local development (`scripts/dev-up.sh`) intentionally uses 7-day Ed25519 certificates (fast, compact, verified under `aws-lc-rs` + `rustls-webpki`).
- **Cargo `tls12` feature-unification audit:** `kube-client 5.3.0` transitively enables `hyper-rustls/tls12` → `rustls/tls12` inside the `tahiti` binary. Tahiti's own TLS crates (`tahiti-tls`, `tahiti-guest-channel`, `tahiti-egress`) do **not** enable `tls12`, enforced in CI by `./scripts/check-tls-features.sh` and `./tests/tls_policy_contract.sh`. Inside the `tahiti` binary, defense-in-depth is enforced at runtime: `tahiti-tls` strips all TLS 1.2 cipher suites from every `CryptoProvider`, pins `&[&rustls::version::TLS13]` on every config builder, and verifies TLS 1.2 rejection on every endpoint in tests.
- **Sibling repositories:** Companion Rust repositories (`tahiti-azure`, `tahiti-browser`, `tahiti-client-rust`) build in independent workspaces and should consume `tahiti-tls` via a pinned git dependency (commit SHA or release tag) from `petal-labs/tahiti`—or vendor a minimal verbatim copy of the policy module where isolated offline packaging is required—and verify their own Cargo feature unification in their own CI.

## Deterministic Security Gates

Run the three built-in security gates to prove each isolation layer locally:

- **Phase 1 gate (lifecycle, auth, Kata driver, lease fencing):**
  ```sh
  ./scripts/verify-phase1-gate.sh
  ```
- **Phase 2 gate (mTLS guest channel, `argv` exec, budgets, confined reads, atomic writes, disk quota):**
  ```sh
  TAHITI_QUOTA_DIR=<small-tmpfs> ./scripts/verify-phase2-gate.sh
  ```
- **Phase 3 gate (host `nftables` deny-all, egress proxy SSRF/DNS/redirect/quota controls, end-to-end guest egress):**
  ```sh
  ./scripts/verify-phase3-gate.sh
  ```

Historical live-cluster evidence records from Kata qualification, control-plane service, guest conformance, guest egress, and sandbox admission live in [`runtime/evidence/`](../runtime/evidence/).

## Accepted Residual Risks

| Residual Risk | Reason and Mitigation |
| --- | --- |
| **Guest kernel or hypervisor escape** | VM isolation reduces risk compared to shared-kernel containers, but cannot remove it completely. Run sandboxes only on dedicated nodes with no host credentials. |
| **Admission policy does not cross-check tenant names** | Kubernetes `ValidatingAdmissionPolicy` validates object shape, not cross-object tenant ownership. The `tahiti` service enforces tenant-to-lease and tenant-to-secret bindings in code. |
| **Single active manager replica** | Exclusive file locking prevents split-brain writes (`replicas: 1`), so control-plane node loss causes brief API downtime until the pod reschedules on the state volume. |
| **Trusted cluster administrators** | A cluster administrator who can modify `RuntimeClass`, node labels, or admission policies can weaken isolation. Restrict cluster-admin permissions and monitor drift with `tahiti doctor`. |
