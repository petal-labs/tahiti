# ADR-020: Egress DNS resolution and IP controls

- Status: Accepted
- Date: 2026-11-17

## Context

The egress proxy (ADR-019) binds each `CONNECT` to an authenticated subject
before any destination policy runs. The policy must then admit only
authorized public destinations. A hostile guest controls the requested name
and can try to reach internal or metadata services in several ways:

- IP literals, and numeric spellings that resolvers read as addresses:
  decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, short `127.1`;
- IPv4-mapped and IPv4-embedding IPv6 addresses;
- private, carrier-grade NAT, and link-local ranges;
- DNS rebinding.

The guest's own DNS must never be trusted.

## Decision

### Names, never addresses

- A destination name must have at least two labels and end in a real
  top-level label: letters only, or an IDNA `xn--` label. A name with a
  trailing dot is refused. This rejects every numeric spelling and every
  single-label name, such as `localhost` or `metadata`, at parse time, so no
  resolver ever sees them. Names compare case-insensitively.
- `CONNECT` to an IP literal is always denied (`denied_ip_literal`), including
  an IPv4-mapped literal. Only allowlisted names can be reached.

### Authorization before resolution

`ResolvingPolicy` takes typed `AllowRule`s:

- an exact host, or `*.suffix`, which matches subdomains only, never the apex
  or a lookalike;
- an explicit list of 1 to 16 ports;
- an optional tenant, or tenant and workspace, scope.

A policy holds at most 256 rules. A name that no rule allows for the
subject and port is denied (`denied_by_policy`) without being resolved, so
the proxy cannot be used to query arbitrary names.

### Resolution on the proxy

- The proxy resolves the name itself with the system resolver of the proxy
  host (`SystemResolver`), which the guest cannot influence. Resolution
  happens exactly once per request and is bounded to 2 seconds. An error,
  timeout, or empty answer, or one with more than 32 addresses, is denied
  (`resolution_failed`).
- `is_public` accepts only globally routable unicast addresses:
  - IPv4 refuses `0/8`, `10/8`, `100.64/10` (which hosts some metadata
    services), `127/8`, `169.254/16` (including `169.254.169.254`),
    `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`,
    `198.18/15`, `198.51.100/24`, `203.0.113/24`, and everything from
    `224/4` up.
  - IPv6 must be in `2000::/3`. That excludes loopback, unspecified,
    IPv4-compatible, unique-local (including `fd00:ec2::254`), link-local,
    site-local, and multicast addresses.
  - An IPv4-mapped address is judged by the IPv4 address it embeds.
  - Prefixes that embed an attacker-chosen IPv4 address are refused outright:
    NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo
    and the other `2001::/23` assignments. Documentation prefixes are refused
    too.
- If any address in the answer is not public, the whole request is denied
  (`denied_unsafe_address`). Mixing public and internal records therefore
  cannot rebind an allowed name.

### Pinning and audit

- An allowed request is pinned to the first address of the all-public answer.
  The proxy connects to exactly that address through its `UpstreamConnector`
  and never resolves the name again for the request. A later request
  resolves afresh and is judged afresh, so a name that rebinds to an internal
  address is denied from then on.
- Every decision is recorded before connecting: the requested `host:port`,
  every resolved address in resolver order, and, when allowed, the pinned
  address. Classification is a pure function of the answer, so the same
  answer always produces the same verdict.

The packet-layer baseline (ADR-018) remains independent: guests can reach
only the proxy, whatever the policy decides.

## Evidence

`crates/tahiti-egress/tests/dns_policy.rs`,
`crates/tahiti-egress/tests/egress_proxy.rs`, and the `address` unit tests
cover:

- allowed public names on IPv4 and IPv6, tunneled to exactly the pinned
  address;
- unauthorized names never resolved, including scope, port, apex, and
  lookalike checks;
- IP literals;
- numeric and obfuscated names;
- every unsafe range, alone and mixed into a public answer;
- rebinding;
- resolver errors, timeouts, empty answers, and oversized answers;
- rule validation.

Mutations that loosened any of these were each caught.

## Consequences

Names whose records mix public and private addresses are refused, and must
be fixed at the DNS level or not allowlisted. Mirrors without a DNS name
cannot be allowlisted. TLS to the destination is end to end, and the proxy
does not inspect it: redirect and protocol revalidation are #23.
