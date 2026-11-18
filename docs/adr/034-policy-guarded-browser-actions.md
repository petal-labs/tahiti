# ADR-034: Policy-guarded browser navigation and actions

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-032 started the browser with no network: every request went to a closed
deny-all proxy. ADR-033 added lease-bound element IDs. Agents now need to
navigate, click, type, and select. Every byte must still cross the
lease-bound egress proxy (ADR-019 to ADR-022), and the guest must still
never reach CDP, run script, or steer the browser outside typed operations.

The egress proxy answers "may this lease reach this host?". It cannot express
browser-level rules:
- a top-level redirect or link to another site;
- a page script changing `location`;
- a popup or new tab that escapes the controlled page.

Chromium also cannot present the proxy's mutual-TLS client certificate.
The proxy's interception authority is per grant, so it changes whenever the
lease is re-issued. Chromium's proxy and trust flags, by contrast, are fixed
at launch.

## Decision

### Egress bridge

- Each session gets a broker-owned loopback bridge, started before Chromium.
  It runs on its own thread and Tokio runtime and is owned by the broker, not
  by the browser's process group. Chromium's only proxy is
  `http://127.0.0.1:<bridge>`, with `<-loopback>` so nothing bypasses it.
  QUIC and non-proxied WebRTC UDP stay disabled.
- The bridge accepts only:
  - loopback peers;
  - at most 64 connections;
  - `CONNECT host:443 HTTP/1.1` heads of at most 8 KiB, read within
    10 seconds;
  - a per-session random `Proxy-Authorization` credential, compared in
    constant time. A missing or wrong credential gets 407. Chromium answers
    that challenge through CDP `Fetch.authRequired`, and the credential is
    never placed in arguments or the environment.

  Everything else gets 405 or 403. IP literals and other ports are refused
  before any egress attempt.
- **Two TLS legs.** For an accepted tunnel the bridge opens a lease-bound
  mutual-TLS `EgressClient` tunnel to the egress proxy, then joins two TLS
  sessions:
  - **Chromium to bridge:** a per-host leaf from a per-session authority. The
    leaf is presented together with that authority. Chromium pins only that
    authority's `SubjectPublicKeyInfo` digest
    (`--ignore-certificate-errors-spki-list`). The authority's key exists only
    in broker memory for the session's lifetime.
  - **Bridge to egress proxy:** the proxy's intercepted session, verified
    against the current grant's interception authority, with ALPN
    `http/1.1` only.
- The bridge copies bytes; it does not parse HTTP. The egress proxy keeps
  sole authority over destinations, DNS and IP rules, redirect
  revalidation, protocols, and quotas.
- **Routes follow the lease.** A `BrowserEgressProvider` (manager side)
  issues the lease's egress identity and registers its grant, as it would for
  a guest. A route is installed before an action:
  - when the session has none;
  - when the lease changes;
  - within 60 seconds of the route's expiry (capped at the lease's expiry).

  A broker without a provider, or a provider failure, refuses the action
  with `egress_unavailable`.

### Navigation scope (same-origin)

- `navigate` accepts only a `NavigationUrl`:
  - `https` on port 443, at most 2,048 bytes;
  - printable ASCII without backslashes;
  - no userinfo;
  - a host of at least two labels with a letter or `xn--` top-level label,
    so no IP literals, numeric spellings, `localhost`, or a trailing dot.
- Every request is paused with CDP `Fetch` at the request stage. Main-frame
  document requests must stay in the exact origin of the latest typed
  `navigate`. That covers each redirect hop, link click, form submission,
  and script-driven `location` change. Off-origin documents are failed with
  `BlockedByClient`, and the action returns `navigation_denied`.
  Subresources and subframes are left to the egress allowlist. To change
  sites, the agent navigates explicitly.

### Popups

New windows are never allowed to run free:
1. Browser- and page-level `Target.setAutoAttach` with
   `waitForDebuggerOnStart` makes every new target start paused.
2. A browser-level `Fetch` interception of document requests sees every
   target from the moment it exists. A popup's first navigation is issued by
   the browser process and can start before the popup's session attaches, so
   this layer is needed. Documents whose frame is a known popup are refused.
   A page target's main frame shares its target ID.
3. Each new page target is recorded as a popup and gets a deny-everything
   interception on its own session. Every request from a session other than
   the controlled page is failed.
4. Only after that interception is confirmed is the popup resumed, so its
   opener can continue, and then closed.
5. The action returns `popup_denied`.

Related iframes and workers are resumed normally. `--block-new-web-contents`
is also set, but headless Chromium does not honor it for script-opened
windows, so it is not relied on. The live tests found three gaps before this
design was settled, each fixed by the step noted:
- the unhonored flag (step 1);
- resuming a popup before its interception was confirmed (step 4);
- an initial navigation that started before the popup's session attached
  (step 2).

The final design passed ten consecutive live runs.

### Typed actions

- New operations, each carrying `session_id`, `lease_id`, and `sandbox_id`:
  - `navigate { url }`;
  - `click { element_id }`;
  - `type_text { element_id, text }`: at most 1,024 characters; newline and
    tab are the only control characters allowed;
  - `select_option { element_id, option }`: a label of 1 to 256 bytes with no
    control characters.

  Requests (at most 8 KiB) reject unknown fields, so selectors, coordinates,
  scripts, raw CDP, and identity cannot be supplied.
- Every action passes the same pipeline:
  1. authentication;
  2. session ownership (tenant, workspace, and run);
  3. the live lease;
  4. element resolution (same session, lease, snapshot generation, and
     document, not expired);
  5. a role check: `type_text` needs a textbox, searchbox, or spinbutton,
     and `select_option` needs a combobox or listbox;
  6. the egress route;
  7. an audit record (`*_authorized`, or `denied`) before the browser is
     touched.

  Typed text is never audited or logged.
- **How each action runs:**
  - Clicks dispatch trusted mouse events at the centre of the node's content
    quad.
  - Typing focuses the node, selects its contents with a fixed broker-owned
    function, and inserts the text.
  - Selection calls a fixed broker-owned function that matches an option by
    label.

  Callers never supply script. After an element action, the broker waits up
  to 400 ms for a page-initiated navigation to begin, and until any that
  started has finished.
- Results are `action_completed { page }`. The page URL never includes
  userinfo, query, or fragment, and the title is redacted (ADR-033).

### Stable errors

| Code | Retry | Meaning |
| --- | --- | --- |
| `navigation_denied` | never | off-origin document, egress refusal (403), or blocked redirect |
| `navigation_failed` | safe | unreachable or unverifiable destination, or timeout |
| `popup_denied` | never | the action tried to open a window, which was closed unrun |
| `element_expired` | never | unknown, superseded, other-lease, other-document, or removed element |
| `element_not_actionable` | never | wrong role, missing option, or no clickable box |
| `egress_unavailable` | safe | no route could be issued or installed |
| `browser_unavailable` | `unsafe` for element actions | the action may have happened; re-observe first |

## Verification

- `tests/browser_actions.rs` uses a fake browser that applies the same
  `NavigationPolicy`, with real lease-bound egress identities. It proves:
  - a form flow with per-action audit;
  - one cached route per lease, refreshed when the lease changes;
  - schema rejection of `javascript:`, `data:`, `file:`, `http:`, `about:`,
    `blob:`, userinfo, IP-literal, numeric, `localhost`, wrong-port,
    backslash, oversized, and control-character URLs, and of `evaluate`,
    `cdp`, selector, coordinate, oversized, and NUL inputs;
  - cross-origin redirects and clicks are denied, and same-origin redirects
    are allowed;
  - the stable egress-denial and failure codes;
  - `popup_denied`;
  - stale, wrong-role, foreign-run, released-lease, and replaced-lease
    actions are denied without reaching the browser;
  - egress, audit, cancellation, and browser failures fail closed, with an
    `Unsafe` retry class for clicks.
- `src/egress_bridge.rs` unit tests prove the 405, 407, wrong-credential,
  no-route, IP-literal, and wrong-port refusals, and that an oversized head
  is dropped.
- `tests/navigation_live.rs` drives real Chromium through the bridge and the
  real egress proxy. A deterministic local "public" site is resolved by a
  table resolver to public addresses and dialed through the proxy's upstream
  connector. It proves:
  - a form is completed (type, select, check, submit), and the POST body is
    verified on the server;
  - IDs expire after the navigation;
  - cross-origin and private redirects, an unlisted destination (recorded by
    the proxy as `denied_by_policy`), and a cross-origin link are denied;
  - `window.open` and `target=_blank` return `popup_denied`;
  - the site never receives a request for the other origin, the private
    host, or the popup target.

  With `TAHITI_PUBLIC_FORM_SITE=1` it also completes a form on a real
  public site (`httpbin.org`) through `SystemResolver` and system roots.
  That run is optional and not required in CI.

## Consequences

The browser can now reach the internet, but only through the same
lease-bound, allowlisted, audited egress path as the guest, and only within
the origin the agent explicitly opened. Pausing every request costs latency
on resource-heavy pages; a narrower interception pattern can be evaluated
without changing the main-frame rule. Credential autofill (TH-06.4),
takeover (TH-06.5), and download quarantine (TH-06.6) build on this action
pipeline.
