# Egress proxy

The `tahiti-egress` crate is the only path off a sandbox. A guest reaches it
over mutual TLS with a lease-bound egress certificate. Each request is bound
to the manager's grant and a live lease before any destination policy runs
(ADR-019).

## Granting egress

```rust
let issued = issuer.issue_with(&manager, &owner, &target, IssueOptions { egress: true })?;
proxy.register(issued.egress_grant().expect("egress was requested").clone())?;
let (bundle, manager_credential) = issued.into_parts();
// Deliver `bundle`: it now carries the guest's egress certificate.
```

Without `egress: true`, the bundle has no egress certificate and the proxy
has no grant. Re-issue after renewing the lease to rotate, and register the
new grant; it replaces the old one. `proxy.revoke(name)` withdraws a grant,
and its open tunnels close within about 100 ms.

## Allowing destinations

`DenyAll` refuses everything. To allow destinations, use `ResolvingPolicy`
(ADR-020) with typed rules:

```rust
let policy = ResolvingPolicy::new(
    vec![
        AllowRule::new("mirror.example.com", &[443])?,
        AllowRule::new("*.pkg.example.org", &[443])?.for_workspace("tenant-a", "workspace-a")?,
    ],
    Arc::new(SystemResolver),
)?;
```

- Only names are allowed. IP literals and numeric spellings such as
  `2130706433` are always refused.
- A name is resolved on the proxy only after a rule allows it for the subject
  and port.
- If any address in the answer is private, link-local, metadata, or
  otherwise not public, the request is denied.
- Otherwise the proxy connects to exactly the first address of the answer.

## Running the proxy

```rust
let proxy = EgressProxy::new(
    &issuer.issue_proxy_identity()?,
    manager.clone(),        // LeaseAuthority: re-checks every lease
    Arc::new(policy),       // a ResolvingPolicy, or DenyAll
    audit_sink,             // fail-closed decision records
    SystemClock,
)?;
proxy.serve(listener).await?;
```

Rotate the proxy certificate before it expires (at most 15 minutes) with
`proxy.rotate(&issuer.issue_proxy_identity()?)`. Run the proxy off sandbox
nodes, and pass its address to the node baseline:

```sh
sudo deploy/node/install-sandbox-deny.sh --pod-cidr 10.244.3.0/24 \
  --pod-interface 'veth*' --proxy 10.96.40.10:3128
```

## Responses and records

| Situation | Guest sees | Record |
| --- | --- | --- |
| No, expired, or foreign certificate | TLS failure | none |
| Certificate with no registered grant (unscoped or revoked) | 403 | `unknown_identity`, no subject |
| Released, expired, or replaced lease | 403 | `inactive_lease` |
| Not `CONNECT`, malformed, oversized | 405 or 400 | `malformed_request` |
| No rule allows the name and port | 403 | `denied_by_policy` |
| IP literal destination | 403 | `denied_ip_literal` |
| Answer contains a non-public address | 403 | `denied_unsafe_address`, with every resolved address |
| Name did not resolve in 2 s, or the answer is empty or over 32 addresses | 403 | `resolution_failed` |
| Policy allows | 200, then tunnel | `allowed`, with resolved addresses and the pinned address (written before connecting) |
| Record cannot be stored | 503 | none (fail closed) |

Records carry the subject from the grant (tenant, workspace, run, sandbox,
lease), the requested `host:port`, the resolved and pinned addresses, and the
time. Identity never comes from
`Proxy-Authorization`, `X-Tahiti-*`, `X-Forwarded-For`, or any other header.

## Testing

```sh
cargo test -p tahiti-egress --all-targets
./tests/egress_proxy_contract.sh
sudo tests/network_baseline_fixture.sh target/debug/tahiti-egress-probe  # proxy exception stage
```
