# ADR-036: Exclusive user/agent browser takeover

- Status: Accepted
- Date: 2026-11-17

## Context

A human operator must be able to take over an agent's live browser: to solve
a step the agent cannot, or to stop it before it does harm. Two controllers
acting at once could click on each other's pages, act on stale element IDs,
or let the agent resume blind on a page the user changed. A disconnected or
crashed operator must not keep authority forever, and every transfer must be
auditable. Until now every browser operation was authorized for the agent
alone, through its sandbox lease (ADR-033, ADR-034, ADR-035).

## Decision

### Who may take over

- An operator authenticates like any principal: a verified `spiffe://`
  identity bound to a tenant, workspace, and run. It is never the agent's
  own identity, and never asserted in a request.
- A `TakeoverPolicy` lists exactly which `(principal, tenant, workspace)`
  may take over. The list is bounded to 1,024 entries, with no duplicates and
  validated identities. A broker without a policy denies every takeover with
  `takeover_denied`.
- An operator may take over only sessions in their own tenant and workspace.
  Any other session is `not_found`, the same answer as an unknown session.
  The operator's run need not be the agent's.
- The policy and the operator's credential are revalidated on every
  takeover operation and every user action.

### One controller per session

- Each session has exactly one controller, held under the session's mutex.
  It is either the agent, or a user with an unexpired control lease
  (`bctl_…`, plus principal, tenant, workspace, and expiry). A control
  **epoch** increments on every transfer.
- **`take_control`:**
  - It waits for any in-flight agent action, which holds the same mutex, so
    the agent is paused between actions, never in the middle of one.
  - It fails with `control_conflict` if another live lease exists.
  - It builds a **fresh snapshot** bound to the new lease and epoch, and
    audits `control_taken` before committing. If that record cannot be
    written, the agent keeps control.
  - It returns the control ID, its expiry, and the snapshot.
- **`renew_control`** extends a live lease; **`release_control`** returns
  control to the agent. Both are audited. A lease lasts the configured TTL
  (default 60 seconds, configurable from 10 seconds to 10 minutes) and never
  outlives the operator's credential.
- **Expiry.** Every operation of either party first checks the lease's
  expiry. An expired lease is audited once as `control_expired`, then control
  returns to the agent. A crashed operator therefore holds authority for at
  most one TTL, and nothing can act on the lease after that.

### What each party may do

- **While a user holds control**, every agent operation is refused with
  `control_held_by_user` (safe to retry once control returns) and audited as
  a denial: snapshot, page metadata, navigate, click, type, select, autofill,
  element resolution, and stop. That includes commands queued before the
  takeover.
- **The user acts** with `user_action { session_id, control_id, action }`.
  The action is one of `snapshot`, `navigate`, `click`, `type_text`, or
  `select_option`, with the same limits, same-origin navigation scope,
  popup containment, and audit as the agent's operations (ADR-034).
  Credential autofill is not offered to users. User traffic uses the egress
  route the session already has; a user cannot install one, so with no route
  every connection fails closed at the bridge.
- **Element IDs are bound to their controller and epoch.** A user's IDs are
  bound to the control lease; the agent's to its sandbox lease. Any transfer
  makes every earlier ID `element_expired`. When control returns, the agent
  must take a fresh snapshot before it can act on elements, so it always
  re-observes the page the operator left.
- **Autofill (ADR-035)** records the control epoch when the credential
  broker approves a fill. The connector refuses to set the secret if a
  takeover happened before the fill, by checking the epoch and the current
  controller.

### Errors

| Code | Retry | Meaning |
| --- | --- | --- |
| `control_held_by_user` | safe | the agent is paused; retry after control returns |
| `control_invalid` | never | the control lease is expired, released, forged, or another user's |
| `control_conflict` | never | another user already holds control |
| `takeover_denied` | never | no policy entry, or no policy configured |

## Verification

- `tests/browser_takeover.rs` covers:
  - takeover pauses every agent operation and returns a fresh snapshot, the
    user acts, release invalidates every earlier ID, and the agent resumes
    after re-observing;
  - policy and workspace binding: unlisted users, other tenants and
    workspaces, expired credentials, and the agent itself are refused, as are
    a second user, stolen or forged control IDs, and a released lease;
  - renewal, expiry back to the agent (audited exactly once), and expiry
    capped by the user's credential;
  - eight threads racing `take_control` produce exactly one winner;
  - an agent thread that re-snapshots and clicks continuously races twenty
    take/act/release cycles. The test requires that the agent both landed
    clicks and was refused; the audit order shows no agent click while the
    user held control. The suite passed 30 consecutive runs locally and 20 on
    Linux.
  - audit failure on takeover leaves the agent in control;
  - strict schemas.
- `tests/browser_autofill.rs` shows a takeover between approval and fill
  sets no secret, and autofill during user control resolves no secret.
- `tests/takeover_live.rs` uses real Chromium through the egress proxy. An
  operator takes over the agent's form, gets a fresh snapshot of the real
  page, fills and submits it (the server checks the posted body), and
  releases control. The agent's pre-takeover ID then fails, and its new
  snapshot shows the page the operator left.

## Consequences

Takeover is a typed, audited, lease-bound transfer with a single choke point,
the session mutex. Live screen streaming and raw input for operators are
outside this ADR: operators act through the same typed vocabulary as the
agent, so every one of their actions passes the same policy.
