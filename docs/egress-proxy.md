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

## Running the proxy

```rust
let proxy = EgressProxy::new(
    &issuer.issue_proxy_identity()?,
    manager.clone(),        // LeaseAuthority: re-checks every lease
    Arc::new(DenyAll),      // the default destination policy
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
| Policy denies | 403 | `denied_by_policy` |
| Policy allows | 200, then tunnel | `allowed` (written before connecting) |
| Record cannot be stored | 503 | none (fail closed) |

Records carry the subject from the grant (tenant, workspace, run, sandbox,
lease), the requested `host:port`, and the time. Identity never comes from
`Proxy-Authorization`, `X-Tahiti-*`, `X-Forwarded-For`, or any other header.

## Testing

```sh
cargo test -p tahiti-egress --all-targets
./tests/egress_proxy_contract.sh
sudo tests/network_baseline_fixture.sh target/debug/tahiti-egress-probe  # proxy exception stage
```
