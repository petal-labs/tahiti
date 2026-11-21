# ADR-050: Key Vault workspace and browser profile key providers

- Status: Accepted
- Date: 2026-11-20
- Amended: 2026-11-21 (the Azure Disk backend consumes these references, ADR-056)

## Context

`WorkspaceKeyProvider` (ADR-028) and `BrowserProfileKeyProvider` (ADR-032)
map a tenant and workspace to an opaque `keyref_` reference for an
encrypted volume. Both had only in-memory catalogs (release blocker B2,
issues #143 and #154). A production provider must not hand out a reference
to a key that no longer exists, is disabled, has expired, or cannot protect
a disk. ADR-028 also asks that key destruction be verified, not assumed.

The Azure Disk CSI volume backend that consumes these references is
ADR-056 (#160). Its disk catalog derives each reference from the same
versioned key ID.

## Decision

### An operator catalog, verified on every resolve

- `KeyCatalog::from_json` reads one closed document: version 1, one vault
  origin, a `workspace_volumes` section, and a `browser_profiles` section.
  Each entry binds a tenant and workspace to a Key Vault key name and a
  pinned version. Each section holds up to `MAX_KEY_BINDINGS` (10,000)
  entries, and a workspace appears at most once in each.
- No key name appears in both sections: a profile and its workspace disk
  never share a key (ADR-032). Workspaces may share a volume key, so a
  deployment can choose per-workspace or per-tenant keys.
- `KeyVaultKeyProvider` implements both provider traits. On every resolve it
  reads the key's attributes, never its material. The key must:
  - exist at the pinned version;
  - be enabled;
  - be inside its `nbf` and `exp` window;
  - be RSA or RSA-HSM, as a disk encryption key must be;
  - allow `wrapKey` and `unwrapKey`;
  - report the exact key ID the catalog names.
  Anything else, and every uncertain answer (unavailable, `401`/`403`,
  malformed, or oversized), fails closed. Nothing is cached, so disabling a
  key stops new attaches at once.
- Tahiti never creates, rotates, or deletes keys.

### The reference pins the version

- The reference is `keyref_kv_` plus 32 hex characters of a domain-separated
  SHA-256 of the full key ID, version included.
- A new key version is therefore a new reference, and under ADR-028 an
  existing volume becomes ineligible to attach. Rotation needs the audited
  re-encryption that ADR-028 requires. It never happens silently.

### Destruction is reported only when certain

- `key_destruction(name)` reports one of three states:
  - `Present`, when the key exists;
  - `SoftDeleted`, when it is deleted but recoverable;
  - `Purged`, only when Key Vault answers `404` for both the key and the
    deleted key.
- A refusal or outage on either call is an error, never `Purged`. An
  identity that may read keys but not deleted keys gets an error rather
  than a false "destroyed". The operator commands of #145 build on this.

### Transport and identity

The client is the `tahiti-azure` client of ADR-048:
- TLS 1.3 only, with explicit roots;
- Entra workload identity for `https://vault.azure.net/.default`;
- one bounded request per call;
- redacted `Debug` and errors.

## Consequences

- Every claim and attach costs one Key Vault read.
- A live run against a real vault
  (`runtime/evidence/azure-2026-11-20-key-vault.json`) resolved a usable
  key and refused a disabled, an elliptic-curve, an expired, and an unknown
  version of a key. It also reported a present, a soft-deleted, and a
  purged key correctly. Key Vault serves disabled and expired keys with
  `200` and reports their state in the attributes, so the provider's own
  checks, not the status code, refuse them.
- A Key Vault outage stops attaches for every workspace whose key it holds.
  `FAULT-KEY-002` proves nothing attaches during it, and that the owner's
  volume attaches with its data intact afterwards.
- Disk encryption with a customer-managed key requires soft delete and
  purge protection on the vault. With purge protection, `Purged` is reached
  only after the retention period ends, so `SoftDeleted` is the expected
  state immediately after a deletion.
