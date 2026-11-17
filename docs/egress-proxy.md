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

## Inside a tunnel

The proxy never relays opaque bytes (ADR-021). For an approved `CONNECT` it:

- verifies the destination's real certificate;
- terminates the guest's TLS with a short-lived leaf from the grant's own
  interception authority;
- relays HTTP/1.1 only.

The guest must trust `EgressIdentity::interception_authority()` (for example
with `SSL_CERT_FILE`). Inside the tunnel:

- `CONNECT`, WebSocket or `h2c` upgrades, HTTP/2-only clients, non-HTTP
  bytes, and a `Host` or target other than the tunnel's are refused.
- Hop-by-hop headers, including `Proxy-Authorization`, never reach the
  destination.
- Every redirect `Location` must be an `https` URL without userinfo or an IP
  literal, and must pass the same allowlist and address checks as a
  `CONNECT`. Otherwise the guest receives a bare 403 instead.
- At most 10 redirects pass per tunnel.

## Budgets

`ProxyOptions::with_quotas(EgressQuotas)` sets per-workspace limits (ADR-022).
The defaults per hour are 1,000 requests and 1 GiB of request plus response
bodies, with 16 concurrent tunnels and tunnels of at most 10 minutes. Override
them per tenant and workspace:

```rust
let quotas = EgressQuotas::new(EgressLimits::default())?
    .with_workspace("tenant-a", "workspace-a", EgressLimits { requests: 100, ..EgressLimits::default() })?;
let options = ProxyOptions::system()?.with_quotas(quotas);
```

When a budget is spent:

- a new request or tunnel gets an empty 429;
- a response that reaches the byte budget is cut at exactly the remaining
  bytes, and its tunnel closes.

Retries and parallel tunnels count like any other request. Counters live in
the proxy process, so a restart resets the current window.

## Running the proxy

```rust
// Verifies destinations against the proxy host's trust store; use
// EgressProxy::with_options and ProxyOptions::new for explicit roots.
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
| Policy allows | 200, then intercepted HTTPS | `allowed`, with resolved addresses and the pinned address (written before connecting) |
| Destination certificate does not verify, or it can't be reached | 502 | `upstream_failed` |
| Redirect passes policy | the 3xx | `redirect_allowed` |
| Redirect fails policy, or more than 10 in the tunnel | bare 403 instead | `redirect_denied`, with the reason |
| Not TLS, not HTTP/1.1, nested `CONNECT`, upgrade, or wrong `Host` | handshake failure, 405, 403, or closed | `protocol_denied`, with the reason |
| Request or byte budget spent, or too many tunnels | 429 | `quota_exceeded`, with the budget |
| Byte budget reached mid-response | truncated, tunnel closed | `quota_exceeded: bytes` |
| Tunnel reaches its maximum duration | tunnel closed | `quota_exceeded: duration` |
| Each forwarded request | — | `request_started` first (503 if it can't be stored), then `request_completed` |
| Record cannot be stored | 503 | none (fail closed) |

Records carry the subject from the grant (tenant, workspace, run, sandbox,
lease), the requested `host:port`, the resolved and pinned addresses, and the
time. A tunnel id links a tunnel's `allowed` record to every request inside
it. Request records add the method, the path without its query (at most 256
bytes), the status, bytes up and down, and the duration. Headers, query
values, and bodies are never recorded. Identity never comes from
`Proxy-Authorization`, `X-Tahiti-*`, `X-Forwarded-For`, or any other header.

## Testing

```sh
cargo test -p tahiti-egress --all-targets
./tests/egress_proxy_contract.sh
sudo tests/network_baseline_fixture.sh target/debug/tahiti-egress-probe  # proxy exception stage
```
