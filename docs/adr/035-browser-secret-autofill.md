# ADR-035: Broker-held browser credential autofill

- Status: Accepted
- Date: 2026-11-17

## Context

Agents must be able to sign in to sites without ever learning the password.
The guest and model are hostile, so a credential that reaches a typed request,
a response, a snapshot, a log, an audit record, a process argument or
environment, or a workspace file is disclosed. Guest-visible long-lived tokens
are prohibited, and authenticated browser state must stay separate from
generic workspace state (ADR-006, ADR-028, ADR-030, ADR-032).

Phase 4 already provides credential mediation that is lease-bound, exact,
approved, revocable, and audited:
- opaque credential references (ADR-023);
- exact-scope authorization over tenant, workspace, run, lease, credential,
  connector, action, resource, and https origin (ADR-024);
- trusted secret resolution, available only inside a connector callback
  (ADR-025);
- exact, expiring, use-counted approval grants (ADR-026);
- revocation checked twice (ADR-027).

## Decision

### The browser is a Phase 4 connector

Autofill introduces no parallel authorization path. It reuses the Phase 4
pipeline unchanged:
- `BrowserAutofillConnector` implements `BrokerConnector` under the fixed
  name `browser-autofill`, for the single action `browser.fill`.
- Resources are `field:username` and `field:password`. The destination is the
  page's exact https origin.
- `BrokerAutofillAuthority` composes `BrokerAuthorizer`, `ApprovalLedger`, and
  `BrokerExecutor` with a trusted `OAuthTokenResolver`.
- `BrokerAuthorizer::with_shared_manager` lets the credential broker and the
  browser broker consult one `LeaseManager`, so a released or expired lease is
  seen by both at once. This is an additive `tahiti-broker` constructor, with
  a regression test.

### Request and binding

- `autofill { session_id, lease_id, sandbox_id, element_id, field, request_id,
  credential_id, grant_id }` carries only opaque references: `req_`, `conn_`,
  and `grant_` identifiers plus a field name. Unknown fields are rejected, so
  a password, secret, value, origin, or tenant can never be supplied.
- **Pipeline.** The browser broker authenticates, checks session ownership
  and the live lease, and resolves the element. The element must be a
  textbox, searchbox, or spinbutton.

  The broker then derives the origin from the page itself, never from the
  request. A page that is not https on a public-looking DNS name is denied.
  It builds the `BrokerActionRequest` for that origin and field.
- **Approval.** The credential broker authorizes against an exact `BrokerRule`
  and consumes one use of the grant. The grant's input digest is empty; the
  field and origin are bound through the action scope. Grants are single-use
  in the live test and expire no later than the lease. An `autofill_authorized`
  record follows. If that record cannot be written, the burned use is not
  executed: denial is preferred over an unaudited secret use (ADR-026).
- **Before typing.** The executor checks revocation, resolves the secret,
  checks revocation again, and calls the connector. The connector then
  re-checks everything immediately before typing:
  - the invocation's action, resource, and destination;
  - that the page's document (`loaderId`) is unchanged;
  - that the page's current origin still equals the approved one;
  - that the element is an `<input>` of the field's kind. Passwords go only
    into `type=password`; usernames into `text`, `email`, or `tel`.

  A page swapped during resolution never receives the secret.

### Secret handling

- **Encoding.** The resolver returns standard base64 of `username NUL
  password` in Phase 4's zeroizing, non-cloneable, redacted, five-minute,
  lease-bounded token wrapper (`login_secret`). That lets passwords with any
  printable characters fit the bounded token charset without changing Phase 4.
  The connector decodes only the requested half, into zeroizing memory, inside
  its callback.
- **Setting the value.** The value is never typed into "the focused
  element". The connector resolves the node in a fresh isolated world on the
  main frame (`Page.createIsolatedWorld`), where page script cannot patch
  prototypes or the native setter. In one `Runtime.callFunctionOn` on that
  verified object it:
  - checks that it is a connected `<input>` of an allowed type, enabled and
    writable, in the main frame (`window.top === window`);
  - sets the value through the native `value` setter;
  - dispatches `input` and `change`.

  The secret is a call argument and crosses only the broker's private CDP
  pipe. It is never placed in a process argument, environment, log, error,
  audit record, or response.

  An earlier version focused the element and used `Input.insertText`. A
  security review flagged it, and a live regression test confirmed the
  attack: a page whose password field moved focus into a cross-origin iframe
  on `focus` received the secret in that frame.
- **Snapshots.** They show the field as `has_value` with no children
  (ADR-033).
- **Profile persistence.** Before every launch the broker enforces profile
  preferences that disable Chromium's credential service, auto-sign-in,
  password manager, and address and card autofill. The settings are merged
  into `Default/Preferences`, written atomically with mode `0600`, and a
  symlinked `Default` is refused. Without this, headless Chromium saved the
  login to `Login Data` with no prompt; the live test caught it. A saved
  password would outlive the grant, expiry, and revocation.
- **What persists.** Only the resulting site session persists, as the site's
  cookie in the encrypted, broker-only browser profile (ADR-032). It is never
  in the generic workspace volume or snapshot manifest (ADR-030).

### Errors

| Code | Retry | Meaning |
| --- | --- | --- |
| `autofill_denied` | never | no rule, grant mismatch, replay, expiry, revocation, insecure or changed origin, or swapped page |
| `element_not_actionable` | never | wrong role, or an input of the wrong kind |
| `credential_unavailable` | safe | the key manager could not resolve the secret |
| `autofill_unavailable` | safe | no autofill authority, or authorization, approval, or audit uncertainty |
| `browser_unavailable` | unsafe | the browser failed after the connector began typing |

Lease, session, element, cancellation, and audit failures use the existing
codes. Every refusal is audited by the browser broker, and also by the
credential broker or approval ledger when it decided.

## Verification

- `tests/browser_autofill.rs` uses the real authorizer, ledger, and
  revocation registry with a fake browser. It proves:
  - the browser receives exactly the broker-held values, checked by SHA-256,
    while no response, snapshot, or audit (browser, broker, approval) holds
    the password, username, encoded form, or any fragment;
  - grants are single-use, field-exact, and expire;
  - fills bind to origin (another origin and plain `http:` are denied) and to
    field kind;
  - a page swapped during resolution gets nothing;
  - key-manager, audit, cancellation, revocation, lease, and foreign-run
    failures fail closed;
  - a broker without an authority refuses;
  - the schema rejects values and malformed references.
- `src/profile.rs` unit tests cover merging the enforced preferences and
  refusing a symlinked profile directory.
- `tests/autofill_live.rs` uses real Chromium, the real egress proxy, and the
  real Phase 4 pipeline. It:
  - fills username and password, and signs in to a local HTTPS site that
    stands in for a public one; the server checks both posted values, and the
    password includes spaces, punctuation, and non-ASCII;
  - shows a password is never typed into a plain text field and the grant
    cannot be replayed;
  - restarts the browser on the retained profile and is still signed in;
  - finds neither the secret, its encodings, nor the session cookie value in
    any response, snapshot, or browser, broker, approval, or egress audit;
  - finds the password in no profile file, and the username not in
    `Login Data`;
  - on Linux, finds the secret in no process's `cmdline` or `environ`;
  - on a page whose password field moves focus into a cross-origin iframe,
    fills the approved main-frame field, while the iframe, which reports
    every keystroke, receives nothing.

## Consequences

Credential autofill inherits every Phase 4 guarantee: exact policy,
lease-bound and single-dispatch approvals, revocation, and audit. The only
exposure of the secret is to the site it was approved for. A production
resolver must return login secrets in the `login_secret` encoding from the
key manager. Exclusive takeover (TH-06.5) and download quarantine (TH-06.6)
are separate changes.
