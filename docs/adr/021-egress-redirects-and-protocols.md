# ADR-021: Egress redirect and protocol revalidation

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-019 and ADR-020 authenticate each `CONNECT`, resolve its name on the proxy,
and pin a public address. Once the tunnel opened, though, the proxy relayed
opaque bytes. It could not see an HTTPS redirect from an approved host to a
private, downgraded, credential-bearing, or unapproved target. It also could
not stop a guest from running WebSockets, HTTP/2, SSH, or a nested `CONNECT`
through an approved destination. ADR-007 requires that every redirect be
revalidated, and that WebSockets and non-HTTP protocols get explicit,
reviewed behavior.

## Decision

### No opaque tunnels

Guests keep using `CONNECT`, so `HTTPS_PROXY`, curl, pip, and similar tools
work unchanged. The proxy never relays raw bytes, however. For an approved
`CONNECT` it:

1. Connects to the pinned address and completes TLS to the destination,
   verified for the destination name against the proxy host's trust store
   (`ProxyOptions::system`; tests inject explicit roots). There is no
   fallback to an unverified connection. A failure answers 502 and is
   recorded as `upstream_failed`.
2. Answers 200, then terminates the guest's TLS with a leaf minted for the
   destination name. The leaf lives at most 15 minutes and comes from the
   grant's own interception authority (below). Only ALPN `http/1.1` is
   offered, so HTTP/2-only clients and non-TLS bytes fail the handshake
   (`protocol_denied: tls_handshake`).
3. Relays HTTP/1.1 between the two TLS sessions while the grant and lease
   stay valid (re-checked every 100 ms).

### Interception authority

Each egress grant gets its own CA, generated at issue time and valid no longer
than the grant. ADR-059 amends this: a lease keeps one CA across its
renewals, valid until the issuing authority expires, so a rotated bundle
never changes what the guest trusts. Leaves still end with their grant. Its key lives only in manager and proxy memory. The guest's
bundle carries only its certificate (`EgressIdentity::interception_authority`),
for the guest's trust store. Another lease's CA never vouches for this
lease's leaves.

### Requests

Each request inside a tunnel must:

- not be `CONNECT` (405, `nested_connect`);
- carry no `Upgrade` header and no `Connection: upgrade` (403, `upgrade`).
  This denies WebSockets, `h2c`, and every other upgrade, and a 101 from the
  upstream is replaced with 502. Allowing WebSockets is a separately reviewed
  change.
- name exactly the tunnel's host and port, in both `Host` and any
  absolute-form target, with the `https` scheme and no userinfo
  (403, `host_mismatch`; 400, `missing_host`). One approved address cannot be
  used to reach another virtual host.

Bytes that do not parse as HTTP/1.x close the tunnel (`not_http`).
Hop-by-hop headers are removed in both directions: `Connection` and the names
it lists, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`,
`Proxy-Authenticate`, `TE`, `Trailer`, and `Upgrade`.

### Redirects

The guest follows redirects itself, so every follow-up is a new request that
passes ADR-019 and ADR-020 again. The proxy vets every 301, 302, 303, 307,
and 308 `Location` before the guest can see it:

- **Relative reference** (`/ok`, `ok`, `?q`): the same, already-approved
  destination.
- **Absolute or network-path reference**:
  - The scheme must be `https`. `http` is a `downgrade`, and anything else
    (`ftp`, `javascript`, `data`, `ws`, …) is `unsupported_scheme`.
  - The target may carry no userinfo (`credentials`) and no IP literal,
    including bracketed and IPv4-mapped forms (`ip_literal`).
  - Backslashes, non-visible ASCII, values over 2 KiB, and numeric or
    single-label hosts are `malformed`.
  - The host and port must then pass the full destination policy for the
    tunnel's subject: allowlist, resolution, and all-public classification
    (`not_allowed`, `unsafe_address`, `resolution_failed`).
- At most 10 redirects pass per tunnel. Every vetted 3xx with a `Location`
  counts, and the 11th is `limit_exceeded`.

A refused redirect is replaced by a bare 403 with no `Location` and no body,
so its target never reaches the guest. The tunnel stays usable. Each decision
is recorded as `redirect_allowed` or `redirect_denied` (with its reason and
any resolved addresses) before the response is released. A redirect that
cannot be recorded is withheld.

## Evidence

`crates/tahiti-egress/tests/egress_http.rs` covers:

- an approved HTTPS redirect between approved destinations, and following it;
- relative and network-path redirects;
- twelve unsafe redirect cases, each replaced and recorded with its reason;
- the redirect limit;
- nested `CONNECT`, WebSocket and `h2c` upgrades, foreign `Host` and
  absolute-form targets;
- credential URLs;
- hop-by-hop stripping;
- non-TLS, HTTP/2-only, and non-HTTP traffic;
- upstream certificate verification;
- redirect audit fail-closed.

The ADR-019 and ADR-020 proxy suites now run over real intercepted HTTPS.
Eleven mutations that weakened these checks were each caught by their own
test.

## Consequences

Guests must trust their interception authority. Since ADR-059 the bundle
Secret mounts it at `/run/tahiti/guest/interception-ca.pem`, and exec names
it in `SSL_CERT_FILE` and the other common trust variables. Certificate pinning in guest tools fails
by design, and HTTP/2 and WebSockets are unavailable. Because every request
and response passes through the proxy, request-level accounting (#24) can be
added there.
