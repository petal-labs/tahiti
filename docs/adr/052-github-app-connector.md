# ADR-052: GitHub App token resolution and the GitHub issues connector

- Status: Accepted
- Date: 2026-11-20

## Context

The broker resolves a short-lived token (ADR-025) and dispatches one
approved action through a connector (ADR-026). Both had only test doubles
(release blocker B2, issues #143 and #156). Two further gaps stood in the
way of a real connector:

- the approval bound an action's input only as a digest, so no connector
  could learn *what* to do;
- a connector needs a way to tell "nothing was sent" from "the provider
  may have acted", because that line decides whether a retry can duplicate
  a side effect.

## Decision

### The approved input reaches the connector

- `ApprovalInput` keeps its normalized arguments and body, in zeroizing
  memory, beside their digest. `consume` attaches the input it verified to
  the `ApprovedBrokerAction`.
- `ConnectorInvocation` exposes `argument`, `argument_names`, and `body`. A
  connector therefore receives exactly the input the approval's digest
  bound, and nothing else.

### Tokens: a GitHub App whose private key never leaves Key Vault

- `GitHubCatalog` is a closed document mapping each `conn_` credential to:
  - an App ID and an installation ID;
  - the App's signing key, a Key Vault RSA key at a pinned version;
  - an owner and 1 to 100 repositories;
  - permissions, from `contents`, `issues`, `metadata`, and
    `pull_requests`, at `read` or `write`.
- `GitHubAppTokenResolver` mints a fresh token on every call:
  1. It builds a short App JWT: `iat` one minute back, `exp` nine minutes
     ahead, issued by the App.
  2. It has Key Vault sign the JWT (`RS256` over its SHA-256 digest), and
     requires the answer to name the pinned key version.
  3. It asks GitHub for an installation token narrowed to the credential's
     repositories and permissions.
- A token that GitHub grants more broadly is refused. The only extra
  permission accepted is `metadata: read`, which GitHub grants every App.
- The token's expiry is the earlier of GitHub's and the broker's 5-minute
  cap (ADR-025), less 30 seconds. The broker checks that cap on its own
  clock, and the margin absorbs any difference between the two.
- Nothing secret is stored, cached, or written back. A failure to sign or
  to mint is retry-safe, and nothing is dispatched.

### `issues.create`, exactly once or not at all

- The connector acts only for `issues.create`, and only for an action the
  broker authorized at its own API origin. The resource is
  `repository:<owner>/<repo>`.
- The input is a `title` (1 to 256 bytes, not blank), optional
  comma-separated `labels` (at most 10, each 1 to 50 bytes), and a UTF-8
  body. Any other argument is refused before anything is sent, so no
  approved input is silently dropped.
- Every outcome is classified by whether the issue may exist:

  | Outcome | Error | Retry safety | Why |
  | --- | --- | --- | --- |
  | No connection or TLS | `unavailable` | `Safe` | Nothing was sent. |
  | `400`, `401`, `403`, `404`, `410`, `422` | `rejected` | `Never` | GitHub refused the request, so nothing was created. |
  | Interrupted, timed out, `429`, or `5xx` after sending | `outcome_unknown` | `Unsafe` | The issue may exist. Nothing retries it. |
  | `201` with an unusable answer | `invalid_response` | `Unsafe` | The issue exists. |

- `tahiti-azure` now classifies a transport failure after the request was
  handed to the connection as `Interrupted`, separately from `Unavailable`.
  `HttpsClient::with_address` pins the connect address while still
  verifying the server certificate for the host.

## Consequences

- Each execution costs a Key Vault signature and a token mint before the
  issue request. A live run
  (`runtime/evidence/github-2026-11-20-app-connector.json`) went from
  approval to a created issue in 1.9 s. The App's private key was a
  non-exportable, sign-only Key Vault key, and the issue matched the
  approved title, labels, and body exactly.
- The App's installation must grant at least the catalog's permissions on
  its repositories. Narrowing happens per token, so one installation can
  serve several credentials with different scopes.
- `FAULT-GITHUB-001` covers four failures:
  - before dispatch: Key Vault unavailable, and GitHub unavailable or
    refusing the token mint;
  - after dispatch: GitHub failing after it created the issue.
