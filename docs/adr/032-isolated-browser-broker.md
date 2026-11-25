# ADR-032: Isolated browser broker and encrypted browser profile

- Status: Accepted
- Date: 2026-11-17

## Context

The project's ADR-008 direction gives agents a browser only through an
accessibility and typed-action broker. The guest never gets raw Chrome DevTools
Protocol (CDP) access, a cookie database, or arbitrary JavaScript. ADR-006
keeps the browser profile as encrypted state, separate from the workspace disk,
the snapshot manifest (ADR-030), and credentials (ADR-023 to ADR-027).

The guest is hostile. It may try to reach a DevTools port or browser socket,
read the browser's environment or process credentials, open profile files,
send a request for another tenant, workspace, or run, or inject CDP methods
through the API. The broker's own dependencies can also fail: identity, clock,
key manager, profile store, audit, or the browser process itself.

DG-03 asks whether an independently encrypted browser profile costs too much
in startup time or usability. Its provisional answer keeps independent
isolation and requires latency and login-retention benchmarks.

## Decision

### Process boundary

- `tahiti-browser` owns every browser process. Chromium runs as a separate OS
  process in its own process group, never inside the agent or guest process.
- CDP is reachable only through `--remote-debugging-pipe`, over descriptors 3
  and 4 that the broker creates at spawn. No TCP or Unix DevTools listener
  exists, and no `DevToolsActivePort` file is written, so a guest has no
  endpoint to dial. `--remote-debugging-port`, `--remote-debugging-address`,
  `--remote-allow-origins`, `--no-sandbox`, `--disable-web-security`, and
  extension loading are never passed.
- The broker clears the environment. The child receives only `HOME`,
  `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME`, all inside the profile, plus a fixed
  `PATH`. Its stdio is null, so process credentials, tokens, and parent
  environment never reach the browser.
- The browser has no network. All traffic goes to a deny-all proxy
  (`127.0.0.1:9`, a closed port). `<-loopback>` removes Chromium's implicit
  localhost bypass, QUIC is disabled, and non-proxied WebRTC UDP is
  forbidden. Without this, Chromium's network service opened background TCP
  connections to external hosts even with `--disable-background-networking`,
  which the Linux live test detected. Brokered navigation (TH-06.3) must
  replace the deny-all proxy with the policy-enforcing egress proxy
  (ADR-019 to ADR-022), never with direct access.
- The browser starts on `about:blank`. The broker verifies the reported page
  before it returns a session and terminates any other initial state as an
  integrity failure.
- Termination sends `Browser.close`, waits a bounded interval, then kills the
  entire process group so zygote and renderer helpers cannot survive. Dropping
  a session or the broker does the same.
- The browser executable is an operator-supplied absolute path. Tahiti does
  not search `PATH` for it. Each CDP reply is capped at 1 MiB, the target list
  at 64 entries, and each wait at a configured timeout of at most 120 seconds.

### Authenticated typed API

- The guest-reachable vocabulary is a closed `BrowserRequest` enum:
  `start_blank_page`, `page_metadata`, and `stop_session`. Requests are
  bounded to 1 KiB and reject unknown fields, trailing data, unknown
  operations, and malformed session IDs. No request can carry a tenant,
  workspace, run, URL, script, profile path, or CDP method.
- Identity comes only from the authenticated `AuthorizationContext`. A context
  without a verified, unexpired credential is denied before any side effect.
- Sessions are bound to the authenticated tenant, workspace, and run. A session
  owned by anyone else returns the same `not_found` as an unknown session, and
  the attempt is audited as a denial.
- Responses carry only an opaque `bsess_` session ID and page metadata: the URL
  (at most 2 KiB) and the title (at most 256 bytes, control characters
  rejected). Responses, errors, and `Debug` output never include profile IDs or
  paths, key references, or CDP endpoints.
- Each broker runs at most one browser per profile and a bounded number of
  sessions (default 16, maximum 256).

### Profile encryption and lifecycle boundary

- A browser profile is persistent per tenant and workspace. Run identity is
  excluded so a login can be retained across runs and compute replacement, but
  each live session is still bound to its run.
- The profile ID uses its own SHA-256 domain (`tahiti-browser-profile-v1`).
  It can never collide with, or be derived as, a workspace volume ID.
- A trusted `BrowserProfileKeyProvider` maps tenant and workspace to an opaque
  `keyref_...` reference. This mapping is independent of the workspace volume
  key mapping (ADR-028), so the profile and the workspace disk never share a
  key, a volume, or a lifecycle.
- Every start compares the store's record with the trusted values: profile ID,
  owner binding, key reference, encryption assertion, and abandoned marker. Any
  mismatch is an integrity failure and is never repaired automatically.
- A production `BrowserProfileStore` must provide provider-managed encryption
  at rest on a broker-only volume that is never mounted into the guest. Inside
  that volume, `--password-store=basic` keeps Chromium from depending on a host
  keyring. At-rest confidentiality comes from the volume key, not from
  Chromium's built-in cookie obfuscation.
- `LocalBrowserProfileStore` is a development and contract-test store. It
  creates canonical, owner-only (`0700`) profile directories, rejects symlinks
  and malformed IDs, and enforces exclusive holds. It does not encrypt by
  itself, so its root must be a dedicated, broker-only encrypted mount.
- Profiles are created on first start and retained when a session stops. The
  generic snapshot manifest never includes them (ADR-030). Deletion, key
  destruction, and key rotation follow ADR-028: each needs a separately
  audited workflow. Abandoned profiles remain quarantined and cannot launch.
- Deletion is the operator command of #190 (ADR-047). Each session's hold
  is an exclusive lock on the store's root, so a profile held by any process
  on that root is refused. Deleting writes a durable tombstone naming the
  key, then removes the profile's files. Under that key the profile is
  abandoned from then on; a new key binding starts a new, empty profile.
  The operator destroys the key, and the service confirms it only when the
  key manager reports it purged.
- While every profile shares one store volume, a profile's own key does not
  encrypt its files: the store volume's key does. Purging a profile's key
  therefore does not crypto-shred the blocks its deletion freed; they stay
  protected by the store volume's key until that volume is destroyed.
  Giving each profile its own volume, encrypted with its own key, is #195.

### Failure, audit, and retry semantics

- Cancellation and identity expiry are checked first. A clock failure, a
  missing or failed key mapping, an audit failure, a profile store failure, or
  an integrity mismatch launches nothing.
- An external audit sink records the authenticated scope, profile ID, decision,
  and trusted time before each start, metadata read, and stop, and records
  every denial. If audit is unavailable, the operation is refused.
- If the browser fails to launch or its initial-page check fails, the browser
  is terminated, the profile hold is released, and the session reservation is
  removed. Those failures, and dependency outages, can be retried safely.
  Conflicts, integrity failures, and invalid requests are never retried
  automatically.

### DG-03 decision and benchmark plan

The DG-03 decision is to keep the browser profile on its own encrypted
volume, with its own key reference. Benchmarks can inform tuning, but changing
this isolation requires a new, explicitly approved ADR (see the
user-approval list in the decision-gate backlog rules).

Benchmark plan, to run on the production runtime (Kata, ADR-005) and storage
class before the Phase 6 exit gate:

| Metric | Method | Comparison |
| --- | --- | --- |
| Cold start to `about:blank` | `start_blank_page` latency, p50/p95 over 100 runs on a new profile | encrypted volume vs. ephemeral tmpfs profile |
| Warm start with retained profile | same, after one prior session wrote state | encrypted vs. tmpfs |
| Volume attach overhead | time from profile claim to mounted path | per storage class |
| Login retention | log in to a test site, stop, then start on new compute; repeat 50 times | fraction of sessions still authenticated |
| Profile growth | profile bytes after 1, 10, and 50 sessions | per storage class |
| Resource overhead | browser and broker CPU and RSS at idle on `about:blank` | encrypted vs. tmpfs |

Results are recorded with the runtime, storage class, Chromium version, and
commit. If the encrypted profile adds unacceptable overhead, the remedies to
evaluate first keep isolation, such as volume pre-provisioning, a different
storage class, or a pre-warmed broker pool. A shared or unencrypted profile is
not an option without approval.

### Verification

- `crates/tahiti-browser/tests/browser_broker.rs` proves:
  - a blank-page start returns only bounded metadata;
  - the launch has no DevTools port, no inherited environment, no shared
    profile, and keeps the Chromium sandbox;
  - CDP-like, identity-bearing, path-bearing, unknown, oversized, and trailing
    requests are rejected;
  - sessions are bound to tenant, workspace, and run;
  - key, audit, store, clock, identity, and cancellation failures launch
    nothing;
  - launch and page-check failures clean up;
  - profile exclusivity and capacity limits hold;
  - a profile is retained across stop and a new run, and dropping the broker
    terminates every browser;
  - tampered profile records are rejected.
- `crates/tahiti-browser/tests/chromium_live.rs` runs against a real Chromium
  when `TAHITI_CHROMIUM` is set (`TAHITI_REQUIRE_CHROMIUM=1` forbids skipping).
  It proves:
  - a blank page loads over the pipe;
  - the profile is `0700` and has no `DevToolsActivePort`;
  - the profile is retained after stop.

  On Linux, it also uses `/proc` to show that no process in the browser group
  owns any TCP or UDP socket, whether listening or outbound, that the command line has no port or
  `--no-sandbox` flag, that the environment is only the allowlist, and that
  the process group is gone after termination.

## Consequences

Browser state is isolated from the agent process and the workspace disk, and
the only way to reach the browser is a narrow, authenticated API that can be
audited. Later Phase 6 work (accessibility snapshots, typed navigation,
autofill, takeover, and download quarantine) extends `BrowserRequest` without
giving the guest a CDP transport. A production encrypted profile store and
Kubernetes placement for the broker and its volume remain separate changes.
Neither can weaken the checks above.
