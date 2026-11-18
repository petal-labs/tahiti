# ADR-033: Redacted accessibility snapshots and lease-bound element IDs

- Status: Accepted
- Date: 2026-11-17

## Context

ADR-008 and ADR-032 give agents a browser only through a typed broker. Typed
actions (TH-06.3) need something to point at, but the guest may never receive
raw DOM or CDP, the cookie database, or field values. Pages are untrusted.
They can contain passwords, token-valued fields, hidden credential inputs,
cookie text, and secrets hidden from sighted users, and a malicious page can
make its accessibility tree arbitrarily large, deep, or strangely shaped.

Element references must not outlive the state they describe. A reference from
an old snapshot, a previous page, or a lease that has since been released,
expired, or replaced (for example, after a pause and resume, ADR-029) must not
act on the current page.

## Decision

### Operation and authorization

- `BrowserRequest` gains `accessibility_snapshot { session_id, lease_id,
  sandbox_id }`. The lease fields are validated as a `LeaseTarget` at parse
  time, and unknown fields are rejected.
- Every snapshot and every element resolution:
  1. re-authenticates the caller;
  2. requires the caller to own the session (tenant, workspace, and run);
  3. checks the caller's live lease through `BrowserLeaseVerifier`, which
     `LeaseManager` implements.

  `NotFound`, `StaleLease`, `Conflict`, and `ExpiredAuthorization` are
  definitive denials (`lease_invalid`, never retried). Any other manager
  error is uncertainty (`lease_unavailable`, safe to retry). Both deny the
  operation and are audited.
- Snapshots are audited before the browser is read, and element resolutions
  are audited for both outcomes. Audit failure denies the operation.

### Redaction

The broker reads `Accessibility.getFullAXTree` over the page's flattened CDP
session, between two reads of the frame's `loaderId`. If the document changed
mid-read, the read fails. The tree is untrusted, so the snapshot is built by
allowlist:

- Each node carries only `role`, `name`, an allowlisted set of boolean
  `states`, `has_value`, `children`, and an optional `element_id`. Values,
  descriptions, URLs, DOM and CDP node IDs, frame and loader IDs, and every
  other property are dropped.
- Editable fields (`textbox`, `searchbox`, `spinbutton`, or any node with the
  `editable` property) are returned without children. Chromium exposes a
  field's value as child `StaticText`; the real-Chromium test proves the raw
  tree contains the password value and the snapshot does not.
- Subtrees marked `hidden` are dropped. That covers `display:none`, `hidden`,
  `type=hidden` inputs, and `aria-hidden`. Ignored wrapper nodes are removed
  and their children kept. `InlineTextBox` fragments are omitted.
- Names have control and invisible formatting characters removed (bidi
  overrides, zero-width characters, soft hyphens) and whitespace collapsed.
  Then any word that looks like a secret becomes `[redacted]`: known token
  prefixes (`sk-`, `ghp_`, `xox`, `AKIA`, `eyJ`, and others), or any
  run of 20 or more token-alphabet characters that mixes letters and digits
  (for example, `sid=…` cookie text). Over-redaction is accepted.
- Roles that are not short ASCII alphanumerics become `generic`.

### Limits

| Limit | Value | Behavior |
| --- | --- | --- |
| CDP reply size | 4 MiB | reply discarded, snapshot fails, reader continues |
| Input nodes | 20,000 | `snapshot_too_large`, never retried |
| Returned nodes | 1,000 | tree truncated, `truncated: true` |
| Returned depth | 32 | deeper nodes omitted, `truncated: true` |
| Name length | 256 bytes | truncated at a character boundary, after a bounded 1 KiB scan |

Traversal recurses only for emitted depth, which is capped at 32. Ignored
chains are walked with an explicit stack, and a visited set ends cycles and
de-duplicates shared children. Malformed input is rejected as
`browser_unavailable`: duplicate or oversized node IDs, wrong types, or an
empty tree.

### Element IDs

- Opaque `bel_` IDs are derived per snapshot from the session, lease,
  document, generation, a broker sequence, and the node's ordinal. They never
  encode DOM node IDs, and they are never reused across snapshots.
- Each session keeps only its latest snapshot's IDs. A new snapshot
  supersedes them, and stopping the session discards them.
- An ID expires at the earlier of the snapshot TTL (default 30 seconds,
  configurable from 1 second to 5 minutes) and the lease's expiry.
- Resolution requires all of the following:
  - the same session;
  - the same lease, still active;
  - an unexpired snapshot;
  - a known ID;
  - the page's current `loaderId` equals the snapshot's.

  Every failure returns the same `element_expired` error, so callers cannot
  probe which condition failed. A document change also discards the stale
  ID table.
- `ResolvedElement` keeps the DOM target inside the broker for TH-06.3.
  Only its role is public.

### Test fixtures

The off-by-default `test-fixtures` feature adds a broker method that loads a
trusted, caller-supplied `data:` document of at most 64 KiB. No
`BrowserRequest` can reach it, and the browser keeps its deny-all network
(ADR-032). CI enables the feature only for the live contract job.

## Verification

- `crates/tahiti-browser/tests/accessibility_snapshot.rs` uses deterministic
  CDP-shaped fixtures to prove:
  - the expected roles, names, and hierarchy;
  - absence of passwords, token values, cookie text, `aria-hidden` and
    `hidden` content, URLs, and internal identifiers;
  - redaction of secret-shaped and control-character text;
  - TTL expiry, supersession, page-change, and lease-change invalidation,
    and lease-capped expiry;
  - other runs are denied;
  - the depth, node, name, and input limits;
  - cycle, DAG, malformed-input, and hostile-role handling;
  - that audit, browser, lease-manager, and cancellation failures deny the
    snapshot.
- `chromium_live.rs` (with `test-fixtures`) renders a sign-in page in real
  Chromium. It checks that roles and nesting are exposed, that field
  contents are never rendered, that none of the page's secrets appear, and
  that an element ID stops resolving after the document changes.
- A unit test proves an oversized CDP reply is skipped without stopping the
  pipe reader.

## Consequences

TH-06.3 can act on short-lived `ResolvedElement` targets without the guest
ever seeing DOM or CDP. Secret-shape redaction is heuristic defense in depth:
the guarantees for credentials come from never returning values, editable
contents, or hidden subtrees, and from autofill staying inside the broker
(TH-06.4).
