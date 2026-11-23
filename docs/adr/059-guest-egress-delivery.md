# ADR-059: Guest egress through the service's proxy

- Status: Accepted
- Date: 2026-11-22

## Context

The egress proxy (ADR-019 to ADR-022) authenticates each guest by a
lease-bound egress certificate, decides each destination, and terminates
the guest's TLS with a leaf from the grant's interception authority.
ADR-058 delivers the guest helper and its bundle into every leased sandbox.
No path yet connected the two: the service never registered a grant, no
proxy was deployed, and ordinary tools in the guest had no way to reach the
proxy (#177).

Four facts shape the design:
- **The proxy checks the manager's lease on every request.** Its
  `LeaseAuthority` is the `LeaseManager` itself, and each grant carries its
  interception authority's private key.
- **Tools speak `CONNECT`, not mutual TLS.** `curl`, Python, Node, and Go
  honour `HTTPS_PROXY` and send a plain `CONNECT host:port` to it. They
  cannot present the guest's egress certificate.
- **Bundles rotate slowly.** The kubelet can take a minute or more to
  deliver a rewritten Secret, so a guest may hold an older bundle while
  the service already uses a newer one (ADR-058).
- **Exec clears the environment.** Commands see only `PATH` and `HOME`.

## Decision

### The proxy runs in the service process

The `tahiti` service runs the egress proxy as a second listener (`egress`
section of the configuration, port 8444 in the shipped install). The proxy
checks every request against the service's own `LeaseManager`, takes its
server identity from the service's guest authority, and the service rotates
that identity every five minutes. Grants and interception keys never leave
the process. There is no registration API, no separate deployment, and no
remote lease check to fail open.

Guests reach the proxy at the service pod's own address and the proxy port.
The binary reads that address from the downward API (`TAHITI_POD_IP`);
without it, the proxy does not start. A restart issues every lease fresh
credentials anyway (ADR-058), so no bundle names an old address for long.

### Egress is granted per identity, and only when asked

An identity binding may list egress rules:

```json
{"principal": "spiffe://…", "tenant": "…", "workspace": "…", "run": "…",
 "egress": [{"host": "api.github.com", "ports": [443]}]}
```

Each rule is an exact host or `*.suffix` and explicit ports, at most 32 per
identity and 256 in all, and applies only to that binding's tenant,
workspace, and run (`AllowRule::for_run`). Rules without an `egress`
section are refused. A sandbox gets egress only when its spec asks for
`network.egress` and its caller's binding has rules. Otherwise the create
is refused with `forbidden` before anything is claimed.

### The grant is registered before the bundle that uses it

When it delivers a lease's credentials with egress, the service:
1. issues the bundle with the guest's egress certificate, the interception
   authority's certificate, and the proxy's address;
2. registers the grant with the proxy;
3. delivers the bundle.

A failed registration delivers nothing, so the create is refused and its
claim released. A failed first delivery revokes the grant it registered.
On renewal the new grant replaces the old one under the same name; a failed
registration keeps the guest's current credentials, which still work until
their own expiry. Releasing a lease revokes its grant at once, and
reconciliation revokes the grant of every lease that ended otherwise. The
proxy also re-checks the lease on every request and every 100 ms inside a
tunnel, so a grant stops working the moment its lease does. After a
restart, a renewal finds whether the lease asked for egress in the lease's
own claim record (`LeaseManager::lease_spec`).

### One interception authority per lease

ADR-021 gave each grant its own authority, valid no longer than the grant.
With slow bundle delivery, that breaks every renewal: the proxy would sign
with the new authority while the guest still trusts the old one. A lease
now keeps one authority across its renewals. Its first issuance creates
it, valid until the issuing authority expires; each reissue
(`GuestCredentialIssuer::issue_egress` with the previous grant) keeps it.
The authority's file in the bundle therefore never changes.

What does not change:
- Leaves still live at most 15 minutes and end with their grant.
- Only this lease's grants hold the key. A previous grant of another lease
  is refused (`forbidden`), so one lease's authority never vouches for
  another's leaves.
- The key exists only in service memory. The proxy forgets it when the
  grant is revoked, and the guest that trusts it ends with its sandbox.

### A loopback forwarder in the helper

`tahiti-guest` listens on `127.0.0.1:3128` (`EgressForwarder`). It binds
the port before any command runs. For each connection it:
1. reads a `CONNECT host:port HTTP/1.1` head of at most 8 KiB and 64 lines
   within 5 seconds;
2. opens mutual TLS 1.3 to the proxy with the bundle's egress identity;
3. sends only `CONNECT host:port` and `Host`, never the tool's other
   headers or proxy credentials;
4. relays bytes both ways, the proxy's answer included.

The forwarder refuses with:
- 405 for another method;
- 400 for a malformed or oversized head;
- 503 without an unexpired egress identity;
- 502 when the proxy cannot be reached.

It serves at most 64 tunnels at once, refuses a listener that is not on
loopback, and takes rotated bundles with the channel server; another
guest's bundle is refused. It holds no policy: the proxy decides.

### Commands are told where the forwarder and the authority are

While the bundle grants egress, exec adds `HTTPS_PROXY` and `https_proxy`
(`http://127.0.0.1:3128`). It also adds `SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS`, naming the authority's
certificate at `/run/tahiti/guest/interception-ca.pem`. The bundle Secret
carries that file beside `bundle.json`, read-only like it, and empty for a
guest without egress. Without egress, commands still see only `PATH` and
`HOME`.

### Exactly one more path through each network layer

- **Kubernetes.** With the proxy configured, the driver creates
  `tahiti-guest-egress`, which admits TCP from every Tahiti pod to the
  service's pods on the proxy port, and verifies it exactly before each
  create and each guest lookup. A weakened policy is never repaired. The
  service's `tahiti-ingress` admits the proxy port only from Tahiti pods in
  the sandbox namespace.
- **Node.** `--proxy` also takes a range and port
  (`--proxy <system-node-pod-cidr>:8444`), since the service pod's address
  changes. A range of `/0` is refused, and a range never admits a sandbox
  pod.

The install verifier allows exactly these policies and bundle Secrets with
exactly the two keys, and checks the service's ingress.

## Evidence

- **Issuer and bundle
  (`crates/tahiti-guest-channel/tests/guest_egress_credentials.rs`):**
  - a lease keeps its authority and proxy across renewals, and a guest
    holding the first bundle trusts the new grant's leaves after the first
    grant expires;
  - another lease's grant is never reused;
  - a proxy address without egress material is malformed.
- **Forwarder (`crates/tahiti-egress/tests/guest_forwarder.rs`), against
  the real proxy:**
  - an allowed destination is reached;
  - a denied one gets the proxy's 403;
  - without egress, nothing is reached;
  - only bounded `CONNECT` heads are forwarded, and only the destination
    crosses;
  - rotation keeps it working past the first bundle's expiry;
  - a released lease is refused;
  - a proxy outage fails each request with 502, then recovers;
  - only loopback is served.
- **Exec (`crates/tahiti-guest-channel/tests/guest_exec.rs`):** the
  variables appear only while the bundle grants egress.
- **Service (`crates/tahiti/tests/guest_egress.rs`), over mutual TLS:**
  - registration precedes delivery;
  - no scope, no egress;
  - an identity without rules, or a service without a proxy, is refused
    and keeps nothing;
  - a failed registration creates nothing;
  - a failed first delivery revokes;
  - renewal rotates the grant and keeps the authority;
  - release and expiry revoke;
  - a renewal after a restart still grants egress;
  - with the real proxy attached, the delivered identity is admitted only
    while its lease lives.
- **Configuration and startup (`crates/tahiti/tests/startup.rs`):**
  - the egress section and rules are closed and bounded;
  - the proxy starts only with its address, roots, and audit stream.
- **Driver (`crates/tahiti-driver-k8s/src/tests.rs`):**
  - the authority is mounted beside the bundle;
  - the egress policy exists only with a proxy, exactly, and blocks
    creates when weakened.
- **Node baseline (`tests/network_baseline_fixture.sh`):** a proxy range
  admits only its port.
- **Mutation testing:** 11 mutants of the forwarder and the service's
  egress rules each fail the tests.
- **Live on AKS with Kata (`crates/tahiti-client/tests/live_egress.rs`,
  `runtime/evidence/azure-2026-11-23-guest-egress.json`):**
  - an identity without rules is refused, and nothing is created;
  - with the shipped install, curl in the guest, configured only by the
    environment, reached the allowed destination through the forwarder,
    under a certificate from the lease's interception authority;
  - a destination no rule names got the proxy's 403;
  - by address, by name, and to the proxy without the guest's identity,
    nothing was reached;
  - renewal rewrote the bundle and kept its authority, and the destination
    still answered once the rotated bundle had arrived;
  - the lease's egress identity, replayed to the proxy, was admitted
    before release and refused after it;
  - a sandbox without egress had no variables and a refusing forwarder,
    and `live_guest.rs` still found every in-guest attempt denied;
  - the proxy's audit records each decision under the lease's subject.

## Consequences

- With a proxy and rules, a sandbox that asks for `network.egress` reaches
  its identity's allowlisted HTTPS destinations through ordinary tools, as
  proven live on Kata.
- A guest stops within about a second of its release, so what it records
  after release proves little. The live proof replays the lease's identity
  instead, as a stolen bundle would.
- ADR-021's per-grant authority becomes per lease, as above.
- The service process now also terminates guest TLS and connects to the
  internet. Its pod reaches the network directly; its egress is not limited
  by a policy, since the proxy's own controls (ADR-020) decide each
  destination.
- Tools that pin certificates, or that ignore `HTTPS_PROXY` and the trust
  variables, cannot use egress. They fail closed rather than reach anything
  directly.
- Plain HTTP is not offered: the proxy carries only intercepted HTTPS
  (ADR-021).
