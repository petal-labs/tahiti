# Authenticated guest channel

The `tahiti-guest-channel` crate connects the manager to the helper running in
each sandbox. ADR-012 records the design decisions.

## Credentials and lifetime

`GuestCredentialIssuer::issue` checks that the caller's authorization is live
and that it owns the requested active lease. It then returns a matched pair:

- a `GuestBundle` for delivery to that guest, and
- a `ManagerCredential` kept in manager memory.

Both certificates name only the guest binding, a hash of tenant, workspace,
run, sandbox, and lease. They expire at the earliest of the lease expiry, the
authorization expiry, and 15 minutes (`MAX_CREDENTIAL_LIFETIME_MS`).

To rotate, renew the lease, call `issue` again, and deliver the new bundle. A
running guest applies it with `GuestServer::rotate`. The `tahiti-guest` binary
re-reads its bundle file every 30 seconds. A replacement for a different
binding is rejected, and an invalid or unreadable replacement leaves the
current bundle in place. A bundle that is not rotated before expiry fails
closed: the guest stops answering, and the manager gets `unauthenticated`.
Restarting the manager discards the issuing authority. Every guest then needs
a newly issued bundle.

## Health checks

`GuestChannelClient::health_check` takes the authorization context, lease
target, credential, and guest address. It returns these stable errors:

| Code | Meaning |
| --- | --- |
| `forbidden` | The lease is stale, released, or owned by someone else, or the credential belongs to another lease or sandbox. |
| `expired` | The manager credential or the authorization has expired. |
| `unauthenticated` | Mutual TLS or the guest's binding check failed. This covers another sandbox, a stale guest certificate, a mismatched lease, and a foreign authority. |
| `unavailable` | The connection failed or the 5-second deadline passed. |
| `invalid_response` | The guest's reply did not match the closed schema. |

Errors carry no identifiers, certificate material, or addresses.

## Running the guest helper

```
tahiti-guest --bundle /path/to/bundle.json --listen 0.0.0.0:7443
```

The helper must run as a non-root user. It exits without serving if any of
these is true:

- the effective uid is 0;
- a Kubernetes service-account token is mounted;
- a `TAHITI_*` or cloud credential or metadata environment variable is set;
- the bundle file is group- or world-accessible;
- the bundle is larger than 16 KiB, fails schema validation, or has expired.

Startup failures print one sanitized line to stderr. The helper writes no
other logs.
