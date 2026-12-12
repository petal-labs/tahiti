# Security Policy

Security is the primary goal of Tahiti. This document explains how to report a vulnerability and how we handle security issues.

## Supported Versions

We provide security fixes for the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| `main` / latest `1.x` | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the **Security** tab in `petal-labs/tahiti`.
2. Select **Report a vulnerability**.
3. Describe the affected component, the reproduction steps, and the security impact.

Include a minimal proof of concept if you can. Do not test against systems you do not own.

## Response Process

- **Acknowledgment:** We aim to acknowledge your report within 3 business days.
- **Triage:** We confirm the issue, assess severity, and agree on a fix timeline with you.
- **Fix and disclosure:** We develop a fix in a private branch, publish a patched release, and credit you in the advisory if you wish.

## Security Boundaries

Tahiti treats the guest sandbox as hostile. See [`docs/security.md`](docs/security.md) for the threat model, enforced invariants, deterministic security gates, and accepted residual risks.

Summary of key boundaries:

- **VM isolation:** Production sandboxes run only in Kata Containers VMs (`kata-qemu`), never in plain containers.
- **Mutual TLS everywhere:** Clients and guest helpers authenticate with TLS 1.3 (preferring hybrid `X25519MLKEM768` key exchange) and mutual TLS.
- **Deny-all network baseline:** Sandbox nodes block all outbound traffic by default with `nftables`. Allowed traffic passes through the lease-bound egress proxy.
- **Immutable identity:** Tenant, workspace, and run identity come only from the authenticated SPIFFE certificate, never from request fields.
- **Digest-pinned images:** Sandbox images must use SHA-256 digests (`@sha256:...`).
- **Post-quantum hybrid TLS and CBOM:** All Tahiti-owned TLS 1.3 links negotiate hybrid `X25519MLKEM768` by default via `aws-lc-rs`, with 256-bit suites on internal mTLS links, pinned `ECDSA-P384` ephemeral/cluster PKI, ML-DSA-ready bundle/authority size ceilings, and `zeroize`-hardened symmetric keys. See [`docs/security.md#cryptography-and-post-quantum-status`](docs/security.md#cryptography-and-post-quantum-status) for the full cryptographic inventory (CBOM), PQ status, and re-review triggers.
