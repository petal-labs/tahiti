# Configuration reference

The `tahiti` service builds its components from one trusted configuration
document. Components that are not yet wired into the service are built by
the embedding deployment. Workloads never supply configuration. Every input
is a closed schema with explicit bounds. Malformed, oversized, unknown, or
uncertain configuration fails closed.

## Defaults

A component that is given no configuration grants nothing:

- **Egress:** `DenyAll`, or a `ResolvingPolicy` with no rules, reaches no
  destination.
- **Connector broker:** an empty `BrokerPolicy` authorizes no action, and an
  empty `CredentialCatalog` resolves no reference.
- **Memory:** an empty `NamespaceBindings` gives no workspace any memory.
- **Workspace volumes:** a volume attaches only for a workspace with its own
  key reference.
- **Sandboxes:** the driver's only production profile is Kata. Its manifest
  is unprivileged, read-only, and bounded.

[`install.md`](install.md#secure-defaults) lists the tests that prove each
default.

## Service

`tahiti --config <path>` reads one JSON document of at most 4 MiB, version 1
(ADR-047). Every field is required, and an unknown field refuses the whole
document.

| Field | Bounds |
| --- | --- |
| `listen` | A socket address, such as `0.0.0.0:8443` |
| `tls.certificate_chain`, `tls.private_key` | PEM files for the server's TLS 1.3 identity |
| `tls.client_ca` | PEM CA that issues workload certificates. Every caller needs a certificate under it: mutual TLS is not optional. |
| `identities` | 1 to `MAX_IDENTITIES` (10,000) bindings of `principal` (a SPIFFE ID, the workload certificate's only URI SAN) to `tenant`, `workspace`, and `run` identifiers. Principals are unique. Each binding may list `egress` rules, `{"host", "ports"}`: an exact name or `*.suffix` and 1 to 16 ports, at most `MAX_EGRESS_RULES_PER_IDENTITY` (32) per binding and 256 in all, applying only to that binding's tenant, workspace, and run. Only a binding with rules gets egress, and only for a sandbox that asks for `network.egress` (ADR-059). |
| `leases.duration_ms` | `MIN_LEASE_DURATION_MS` (1 second) to 24 hours. Every grant and renewal lasts exactly this long. Suggested: 900,000 (15 minutes). |
| `reconcile.interval_ms` | `MIN_RECONCILE_INTERVAL_MS` (100 ms) to `MAX_RECONCILE_INTERVAL_MS` (60 s). Suggested: 5,000. |
| `state.path` | The `FileStateStore` file. The service holds an exclusive lock on a sibling `.lock` file while it runs (ADR-062). |
| `state.anchor` | Required in production (ADR-062, #146). The lease state's rollback anchor: `account_url`, an `https://` Azure Storage origin; `container`, a container name; `blob`, a blob name of lowercase letters, digits, `-`, `_`, `.`, and `/`; and `roots`, an absolute path to a PEM bundle trusted for Azure Storage and Entra. The service reaches it with its workload identity, which needs `Storage Blob Data Contributor` on the container. The container must be outside anything restored with the state's volume. |
| `audit.control`, `audit.lifecycle`, `audit.exec`, `audit.files`, `audit.runtime` | Five distinct append-only, owner-only JSONL files. `audit.files` records each file write and directory creation: a `started` record before the guest is contacted, then exactly one outcome, with a keyed path reference instead of the path (ADR-016, #77). |
| `audit.reference_key` | The deployment reference key file (ADR-043): at least `MIN_REFERENCE_KEY_BYTES` (32) and at most 4,096 raw bytes, read once at startup. It keys the path references in `audit.files`. Use the same key the brokers use, so references correlate across components. Without a valid key the service does not start. |
| `kubernetes.namespace` | The sandbox namespace, a DNS label. The runtime is always the production Kata profile; no field selects another. |
| `workspace_volumes` | Required in production (ADR-057). Five absolute paths: `disk_catalog` (the `DiskCatalog`, whose `namespace` must equal `kubernetes.namespace`), `key_catalog` (the `KeyCatalog`), `record_key` (the `RecordKey` file), `roots` (a PEM bundle trusted for Key Vault and Entra), and `audit` (a fifth append-only JSONL stream for volume decisions). Keys resolve through AKS workload identity. Without the section, sandboxes get an ephemeral workspace, which production refuses. |
| `browser_profiles` | Optional (ADR-032, #190). `root`: the absolute path of the browser profile store, a dedicated, broker-only, encrypted mount that already exists. Each profile's key comes from the `browser_profiles` section of the `workspace_volumes` key catalog, so the section needs `workspace_volumes`, and `operators` to act on it. Without the section, the browser profile commands refuse. |
| `operators` | Optional (ADR-047, #145). `audit`, a distinct append-only JSONL stream of operator commands, and `identities`: 1 to `MAX_OPERATORS` (64) bindings of `principal` (a SPIFFE ID) to `tenants`, 1 to `MAX_OPERATOR_TENANTS` (1,024) distinct tenant identifiers it may manage. No operator principal may also be a workload principal. Without the section, no operator command is served. |
| `egress` | The in-process egress proxy (ADR-059): `listen`, a socket address with a non-zero port, such as `0.0.0.0:8444`; `roots`, a PEM bundle the proxy verifies destinations against; and `audit`, a distinct append-only JSONL stream of egress decisions. Guests reach it at the pod address in `TAHITI_POD_IP`, without which it does not start. Rules without this section are refused. |

Every path is absolute, with no `.` or `..` component, and no two paths name
the same file. At startup the service proves its TLS material, its identity
policy, every audit file, the Kata `RuntimeClass` and namespace isolation,
and its lease state, in that order. It refuses to start on the first
failure: lease state that another manager holds, or that is older than its
rollback anchor, is a failure too ([`recovery.md`](recovery.md#recovering-from-a-refused-lease-state)).

With workspace volumes, each sandbox mounts its workspace's claim at
`/workspace`, attached to its lease before it is created and released only
after reconciliation reaps it. A workspace runs one sandbox at a time; a
second create there is refused as `lease_conflict` (ADR-057).

| Limit | Value |
| --- | --- |
| Concurrent connections | `MAX_CONNECTIONS` (256); one request per connection |
| Handshake, request head, whole request | `HANDSHAKE_TIMEOUT` (10 s), `HEADER_TIMEOUT` (10 s), `REQUEST_TIMEOUT` (120 s) |
| Request bodies | 65,536 bytes of JSON; 16 MiB for a file write |
| Running commands | `MAX_ACTIVE_EXECS` (64); a further exec is refused |
| Reaps per reconciliation pass | `MAX_REAPS_PER_PASS` (32) |

## Runtime profiles

| Setting | Values | Default and bounds |
| --- | --- | --- |
| `KubernetesDriverConfig::new(namespace)` | The production profile: `kata-qemu`, VM isolation | The namespace must be a DNS label. |
| `KubernetesDriverConfig::local_development_gvisor(namespace, Adr005LocalDevelopment::acknowledge_not_production())` | The gVisor development profile | Needs the typed ADR-005 acknowledgment. Never use it for hosted workloads. |
| Sandbox manifest | Fixed by the driver | `runtimeClassName` from the profile. Nodes labelled `tahiti.dev/network-baseline=v1`. Requests 100m CPU and 128 MiB; limits 1 CPU and 1 GiB. Workspace emptyDir 1 GiB, `/tmp` 256 MiB. Non-root (uid 65532), read-only root, every capability dropped, no host namespaces, no service-account token. Not configurable. |
| Runtime audit sink | `RuntimeAuditSink` | Every create's runtime decision is recorded before the create. An audit failure refuses the create. |

## Leases and lifecycle

| Setting | Bounds |
| --- | --- |
| Lease duration | 1 ms to `MAX_LEASE_DURATION_MS` (24 hours) |
| Idempotency key | Up to `MAX_IDEMPOTENCY_KEY_BYTES` (128); retained for `IDEMPOTENCY_RETENTION_MS` (24 hours) |
| Cleanup retries | `MAX_RECONCILE_ATTEMPTS` (3) per ended lease |
| State store | `FileStateStore(path)`: an owner-only file of at most `MAX_STATE_BYTES` (1 MiB), in a directory writable only by the Tahiti service identity |
| Lifecycle audit | `FileLifecycleAuditSink(path)`: append-only, owner-only JSONL |

A released or expired sandbox ID cannot be leased again until reconciliation
has reaped it ([`recovery.md`](recovery.md)).

## Egress

| Setting | Bounds |
| --- | --- |
| `AllowRule::new(pattern, ports)` | An exact name, or a `*.suffix` pattern, with up to `MAX_RULE_PORTS` (16) ports. Scope it with `for_tenant`, `for_workspace`, or `for_run`. An unscoped rule applies to every tenant. The service scopes each identity's rules with `for_run`. |
| Rules per policy | `MAX_RULES` (256) |
| Resolution | On the proxy only. `DEFAULT_RESOLVE_TIMEOUT` (2 s). At most `MAX_RESOLVED_ADDRESSES` (32). One non-public address denies the whole answer. IP literals are never allowed. |
| Redirects | Up to `MAX_REDIRECTS` (10), each re-authorized. Locations up to `MAX_LOCATION_BYTES` (2,048). |
| `EgressLimits` default, per workspace | 1,000 requests and 1 GiB per hour; 16 concurrent tunnels; each tunnel open at most 10 minutes. Windows up to `MAX_QUOTA_WINDOW` (7 days), tunnels up to `MAX_TUNNEL_DURATION` (24 hours), up to `MAX_WORKSPACE_OVERRIDES` (1,024). |
| Proxy | Up to `MAX_PROXY_CONNECTIONS` (256). Request heads up to `MAX_HEAD_BYTES` (8 KiB) and `MAX_HEADERS` (64). Every request needs a guest identity bound to a live lease (ADR-019). Its server certificate is rotated every `PROXY_ROTATION_INTERVAL` (5 minutes). |
| Guest forwarder | `127.0.0.1:FORWARDER_PORT` (3128) in every guest. Up to `MAX_FORWARDED_CONNECTIONS` (64). `CONNECT` heads up to `MAX_FORWARDED_HEAD_BYTES` (8 KiB) and 64 lines, within `FORWARD_TIMEOUT` (5 s), which also bounds reaching the proxy. |

Scope every rule to a workspace unless the destination is intended for every
tenant. The red-team probe `RT-NET-001` fails on tenant-blind rules.

## Connector broker

| Setting | Bounds |
| --- | --- |
| `ApprovedCredential::new(tenant, reference, connector, display_name)` | The reference is `conn_` plus 32 lowercase hex characters. The display name is up to 128 bytes. The catalog holds metadata only, never a secret. |
| `BrokerRule::new(identity, action)` | Binds one tenant/workspace/run to one exact credential, connector, action, resource, and destination. Up to `MAX_BROKER_RULES` (256). |
| `ApprovalGrant::for_action` | Bound to the exact action and input. Up to `MAX_APPROVAL_USES` (16) uses, and up to `MAX_APPROVAL_GRANTS` (1,024) grants. Input up to `MAX_APPROVAL_ARGUMENTS` (32) and `MAX_APPROVAL_BODY_BYTES` (64 KiB). |
| `OAuthTokenResolver` | Tokens live at most `MAX_OAUTH_TOKEN_LIFETIME_MS` (5 minutes), and stay inside broker execution (ADR-025). In production, `GitHubAppTokenResolver` (see [GitHub](#github)). |
| Revocation | Up to `MAX_REVOKED_CONNECTORS` (64) and `MAX_REVOKED_GRANTS` (1,024). Durable before audit (ADR-027). |
| `ResponseProjection` | Only the named response fields reach the guest. |
| `ApprovalStateStore`, `RevocationStateStore` | In production, `BlobApprovalStateStore` and `BlobRevocationStateStore` (see [Durable state stores](#durable-state-stores)). Snapshots up to `MAX_APPROVAL_STATE_BYTES` (1 MiB) and `MAX_REVOCATION_STATE_BYTES` (128 KiB). |

## External audit

Broker, approval, revocation, memory, volume, egress, and runtime decisions
are recorded in Azure append blobs before they take effect (ADR-049).

| Setting | Bounds |
| --- | --- |
| `BlobAuditLog::open(container, prefix)` | A `BlobContainer` as below. `prefix` is a blob name of up to 192 bytes, such as `audit/broker`. Opening creates the first segment, so a log that cannot write refuses to open. |
| `BlobAuditSink::new(log)` | Implements every audit sink trait. One log may serve several sinks; each record names its `kind`. |
| Records | One per append block, at most `MAX_AUDIT_RECORD_BYTES` (64 KiB), hash-chained. A segment rolls over after `MAX_SEGMENT_RECORDS` (49,000). |
| `verify_segment(bytes)` | Checks a downloaded segment's chain and names the first line that breaks it. |

The audit container must carry a time-based immutability policy with
protected append writes allowed (`allowProtectedAppendWrites`), and a
retention period the deployment chooses. Lock the policy once the period is
settled. Use a container separate from the state stores': those blobs are
replaced on every change, which an immutability policy would refuse. Grant
the writing workload identities `Storage Blob Data Contributor` on the audit
container only, and auditors `Storage Blob Data Reader`.

## GitHub

The broker resolves GitHub App installation tokens through Key Vault and
creates issues with the approved input (ADR-052).

| Setting | Bounds |
| --- | --- |
| `GitHubCatalog::from_json` | At most `MAX_GITHUB_CATALOG_BYTES` (1 MiB): `{"version": 1, "api": "https://api.github.com", "vault": "https://<name>.vault.azure.net", "credentials": [...]}`. Each of up to `MAX_GITHUB_CREDENTIALS` (1,000) credentials is `{"reference": "conn_<32 hex>", "app_id", "installation_id", "key", "key_version", "owner", "repositories": [...], "permissions": {...}}`. It names 1 to `MAX_TOKEN_REPOSITORIES` (100) repositories, and permissions from `contents`, `issues`, `metadata`, `pull_requests` at `read` or `write`. |
| `GitHubAppTokenResolver::new(catalog, vault, api)` | `vault` is a `KeyVaultClient` for the catalog's vault, and `api` an `HttpsClient` for its API origin. Tokens last at most 5 minutes less 30 s. |
| `GitHubConnector::new(api)` | Serves `issues.create` for actions authorized at the API origin. A `title` of 1 to `MAX_TITLE_BYTES` (256) bytes; up to `MAX_LABELS` (10) comma-separated `labels` of up to `MAX_LABEL_BYTES` (50) bytes; a UTF-8 body. Each request has a deadline of `GITHUB_TIMEOUT` (30 s), or `with_timeout`. |

Import the App's private key into Key Vault as an RSA key that allows only
`sign`. Grant the broker's identity `Key Vault Crypto User` on that key.
Install the App on each repository named in the catalog, with at least the
catalog's permissions.

## Artifacts

Workspace output is quarantined, scanned by Defender for Storage, and
published to an immutable container (ADR-031, ADR-051).

| Setting | Bounds |
| --- | --- |
| `BlobArtifactQuarantine::new(container)` | The quarantine container. Entries are `quarantine/<64 hex>`, written once, at most `MAX_ARTIFACT_BYTES` (1 MiB). |
| `DefenderScanner::new(container, deadline)` | The same quarantine container, on an account with Defender for Storage on-upload malware scanning that writes its index tag. `deadline` is `MIN_SCAN_DEADLINE` (1 s) to `MAX_SCAN_DEADLINE` (15 min). Only `No threats found` publishes; only `Malicious` is malware; anything else leaves the artifact in quarantine. |
| `BlobArtifactStore::new(container)` | The artifact container, with a time-based immutability policy. Objects are `objects/sha256/<hex>`; receipts are `receipts/<64 hex>.json`, at most 8 KiB. `read(artifact_id)` verifies the object against its own address. |

Grant the publishing identity `Storage Blob Data Contributor` on both
containers. Also give it a custom role holding only
`Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read`
on the quarantine container: Contributor cannot read index tags, so without
it every scan fails closed. Do not use `Storage Blob Data Owner`, which can
also write tags. Give no identity but Defender tag write on the quarantine
container: a forged index tag is a forged verdict. On-upload malware
scanning needs the `Microsoft.EventGrid` resource provider registered.

## Key Vault keys

`KeyVaultKeyProvider` resolves workspace volume and browser profile keys
from an operator catalog, and verifies each key in Key Vault on every
resolve (ADR-050).

| Setting | Bounds |
| --- | --- |
| `KeyCatalog::from_json` | At most `MAX_KEY_CATALOG_BYTES` (4 MiB). `{"version": 1, "vault": "https://<name>.vault.azure.net", "workspace_volumes": [...], "browser_profiles": [...]}`. Each entry is `{"tenant", "workspace", "key", "key_version"}`. Keys are 1 to 127 letters, digits, and hyphens; versions are 32 lowercase hex characters. Up to `MAX_KEY_BINDINGS` (10,000) entries per section; a workspace at most once per section; `workspace_volumes` is not empty. No key backs both a volume and a profile. Unknown fields refuse the document. |
| `KeyVaultClient::new(vault_url, roots, tokens)` | The vault's HTTPS origin, the only trusted roots (TLS 1.3), and a token source for `KEY_VAULT_SCOPE`. Each call, token included, has a deadline of `KEY_VAULT_TIMEOUT` (30 s). |
| `KeyVaultKeyProvider::new(client, catalog)` | The catalog's vault must be the client's. A resolved key must be enabled, inside its validity window, RSA or RSA-HSM, allow `wrapKey` and `unwrapKey`, and match the pinned version. |
| `key_destruction(name)` | `Present`, `SoftDeleted`, or `Purged`. Any uncertain answer is an error, never `Purged`. |

Grant the workload identity `Key Vault Crypto Service Encryption User` on the
keys, and `Key Vault Reader` to report destruction. A new key version is a
new reference, so rotating a key needs ADR-028's audited re-encryption.

## Durable state stores

The approval, revocation, and PetalFlow binding stores keep their state in
Azure Blob Storage and replace it only by compare-and-swap on the blob's
entity tag (ADR-048). Every broker and worker that names the same container
shares the state.

| Setting | Bounds |
| --- | --- |
| `BlobContainer::new(account_url, container, roots, tokens)` | `account_url` is the account's HTTPS origin, such as `https://account.blob.core.windows.net`, with no path or query. `container` is an existing container: 3 to 63 lowercase letters, digits, and single hyphens. `roots` are the only CAs trusted, over TLS 1.3. Each call, token included, has a deadline of `BLOB_TIMEOUT` (30 s). |
| `BlobName::new` | 1 to 256 bytes of lowercase letters, digits, `-`, `_`, `.`, and `/` between segments; no `.` or `..` segment. Give the approval and revocation stores distinct names, such as `broker/approvals.json` and `broker/revocations.json`. |
| `WorkloadIdentityConfig::from_env` | `AZURE_TENANT_ID` and `AZURE_CLIENT_ID` (GUIDs), and `AZURE_FEDERATED_TOKEN_FILE` (an absolute path), as the AKS workload identity webhook sets them. `AZURE_AUTHORITY_HOST` defaults to `https://login.microsoftonline.com`. The token file is at most `MAX_TOKEN_BYTES` (16 KiB). |
| `WorkloadIdentity::new(config, STORAGE_SCOPE, roots)` | Exchanges the federated token for a Blob Storage token, cached until five minutes before it expires. Token responses are at most 64 KiB; lifetimes are 1 minute to 24 hours. |
| `BlobBindingsConfig` (Go) | `AccountURL`, `Container`, and `Tokens` as above, and a `Prefix` of up to 128 bytes, such as `petalflow/bindings`. `RootCAs` defaults to the system roots. `Timeout` defaults to `DefaultBlobTimeout` (30 s). `NewWorkloadIdentity(WorkloadIdentityFromEnv(StorageScope))` is the token source. |

Grant the workload identities the `Storage Blob Data Contributor` role on
that container only. Any party that can write the container can replace
the state. A missing container is never read as empty state: it fails
closed, as does every other unexpected answer.

## Memory broker

| Setting | Bounds |
| --- | --- |
| `NamespaceBindings::from_json` | Schema version 1, revision 1 or above. Bindings are immutable once loaded; a change is a new document at a higher revision, and audit names the revision that decided (ADR-042). Up to `MAX_NAMESPACE_BINDINGS` (1,024). One binding per workspace. A namespace is never shared across tenants. Each binding's access is `read` or `read_write`. |
| Requests | Keys up to 256 bytes, values up to 64 KiB, lists up to 100, TTL up to 30 days. Replies up to `MAX_CORTEX_REPLY_BYTES` (256 KiB). |
| `expected_version` | 1 or above. Cortex treats 0 as no condition, so it is refused (ADR-053). |
| `CortexSseTransport::new(endpoint, roots, tokens)` | Cortex's SSE endpoint behind the authenticating proxy, such as `https://cortex.internal:9443/sse`: HTTPS, no credentials, query, fragment, or `.` or `..` segment. The only trusted roots (TLS 1.3). A token source for the proxy's bearer credential. Each call has a deadline of `CORTEX_TIMEOUT` (30 s), or `with_timeout`; one event holds at most `MAX_CORTEX_EVENT_BYTES` (1.06 MiB), and one stream at most `MAX_CORTEX_STREAM_BYTES` (2.1 MiB). |
| `CortexCredentialFile::new(path)` | The mounted secret holding the bearer credential, read on every call: visible ASCII up to 16 KiB, with one optional trailing newline. |

Run Cortex with `cortex serve --transport sse` behind a proxy that
terminates TLS 1.3, refuses any request without the credential, removes the
credential before forwarding, and does not buffer the event stream. Admit
only the broker to the proxy, and only the proxy to Cortex: Cortex
authenticates nothing.

## Workspace volumes

| Setting | Bounds |
| --- | --- |
| `WorkspaceKeyProvider` | Maps each tenant/workspace to its own opaque key reference. An empty mapping is rejected. Changing a reference makes the volume ineligible to attach (ADR-028). In production, `KeyVaultKeyProvider` (see [Key Vault keys](#key-vault-keys)). |
| `WorkspaceVolumeBackend` | `AzureDiskVolumeBackend` (ADR-056), or another backend that keeps the data encrypted at rest with the referenced key. |
| `DiskCatalog::from_json` | Version 1, unknown fields refused, at most `MAX_DISK_CATALOG_BYTES` (1 MiB). The claims' `namespace`, a DNS label; `disk_size_gib`, 1 to 4,096; and 1 to `MAX_DISK_CLASSES` (256) `classes`, each a versioned Key Vault `key_id` exactly as its Disk Encryption Set holds it, a `storage_class`, and that `disk_encryption_set`'s resource ID. A key, storage class, or Disk Encryption Set appears at most once. |
| `RecordKey::new` / `RecordKey::from_file` | 32 to 64 bytes, not one repeated byte, held only by the control plane. It protects each claim's record and holder. |
| `AzureDiskConfig` | `with_reader_image` takes only a `sha256`-pinned image providing BusyBox's tools, default `DEFAULT_READER_IMAGE`; `with_checksum_timeout` up to 30 minutes, default 5; `with_api_timeout` up to 60 s, default `DISK_API_TIMEOUT` (10 s). |
| Snapshots | Manifests carry no secret. A restore re-authorizes (ADR-030). |

Each storage class in the disk catalog must use `disk.csi.azure.com`, name
its key's Disk Encryption Set in `diskEncryptionSetID`, and reclaim with
`Retain`; the backend refuses to create a claim on any other. Grant the
control plane, in the catalog's namespace, `get`, `create`, and `update` on
`persistentvolumeclaims`, `create` and `delete` on `jobs`, and `list` on
`pods`, and cluster-wide `get` on `storageclasses` and `persistentvolumes`.

## Browser

| Setting | Default and bounds |
| --- | --- |
| `BrowserLimits` | Up to 16 sessions. Snapshot elements expire after 30 s, control after 60 s. |
| Navigation | URLs up to 2,048 bytes, re-checked by egress policy (ADR-034). |
| Downloads | Up to `MAX_SESSION_DOWNLOADS` (64) per session, quarantined (ADR-037). |
| Profile | An encrypted per-workspace profile under a key reference separate from the volume's (ADR-032). In production, its key comes from the `browser_profiles` section of the Key Vault catalog. |

## Supply chain

| Setting | Bounds |
| --- | --- |
| `TrustPolicy::from_json` | Schema version 1. The revision never rolls back. Up to `MAX_TRUSTED_KEYS` (16) Ed25519 keys, `MAX_ALLOWED_REPOSITORIES` (256), `MAX_ALLOWED_BUILDERS` (16), `MAX_REVOKED_DIGESTS` (4,096), and `MAX_VULNERABILITY_WAIVERS` (256). Every waiver has an expiry. Scans are at most `MAX_SCAN_AGE_SECONDS` (30 days) old. |
| Images | Pinned by digest, at most 512 bytes. Admitted only with signed provenance, SBOM, and scan attestations (ADR-044). |
| `AttestationSource` | `OciAttestationSource`, or another source. It never decides trust (ADR-055). |
| `OciConfig::new(registry, entra)` | The registry's HTTPS origin, such as `https://tahiti.azurecr.io`: lowercase, with no path, query, or credentials. `entra` supplies Entra tokens for `ACR_SCOPE`, such as `WorkloadIdentity`; the registry exchanges them for pull tokens scoped to one repository, each reused for `ACR_TOKEN_REUSE` (5 minutes). `with_blob_hosts(hosts)` names up to `MAX_BLOB_HOSTS` (16) hosts or `.`-prefixed suffixes that blob downloads may redirect to, such as `.blob.core.windows.net`; without any, a redirected download fails. `with_timeout` per request, up to 60 s, default `OCI_TIMEOUT` (10 s); `with_deadline` per fetch, up to 120 s, default 30 s. |
| `OciAttestationSource::new(config, roots)` | The only trusted roots (TLS 1.3), for the registry and every blob host. Attestations are DSSE referrers of artifact type `application/vnd.dsse.envelope.v1+json`: at most `MAX_ATTESTATIONS` (32), each at most 4 MiB. |

Give the admission identity `AcrPull` on the registry, and allow
`.blob.core.windows.net`, where ACR redirects blob downloads. A failed fetch
rejects the start as `attestations_unavailable`; alert on a rising count.

## Telemetry

| Setting | Notes |
| --- | --- |
| Reference key | One per deployment, shared by PetalFlow and the Rust brokers. Rotating it breaks correlation, by design (ADR-043). |
| `TelemetrySink` | `OtlpLogExporter`, or another sink. Audit is written before telemetry. |
| `OtlpConfig::new(endpoint, service_name)` | The collector's OTLP/HTTP origin, such as `https://otel-collector.observability:4318`: HTTPS, with no path, query, or credentials; records go to `/v1/logs`. `service_name` is 1 to 64 bytes of lowercase letters, digits, and `_ . -`. `with_bearer(tokens)` sends a bearer token. `with_queue_capacity` is 1 to `MAX_OTLP_QUEUE` (65,536), default 2,048; `with_batch_records` 1 to `MAX_OTLP_BATCH` (512); `with_flush_interval` up to 60 s, default 1 s; `with_timeout` per attempt, default `OTLP_TIMEOUT` (10 s). |
| `OtlpLogExporter::start(config, roots)` | The only trusted roots (TLS 1.3). `emit` only queues; `stats()` counts `exported`, `failed`, `rejected`, and `queue_full`; `shutdown(timeout)` drains the queue (ADR-054). |

Configure the collector's OTLP/HTTP receiver with TLS 1.3 and, for a shared
collector, bearer authentication. Alert on a rising `failed` or `queue_full`:
they are telemetry the exporter could not deliver. The audit still holds
every decision.
