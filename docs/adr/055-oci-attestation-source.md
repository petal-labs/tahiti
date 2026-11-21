# ADR-055: An OCI registry attestation source on Azure Container Registry

- Status: Accepted
- Date: 2026-11-21

## Context

Image admission (ADR-044) verifies an image's signed provenance, SBOM, and
vulnerability scan before any sandbox starts. It reads them through an
`AttestationSource`, and only test implementations existed, so a deployment
had no way to fetch them (release blocker B2, issues #143 and #157).

Tahiti runs on AKS, and its images live in Azure Container Registry. OCI 1.1
stores an artifact that refers to an image as a *referrer*: a manifest whose
`subject` is the image's digest, listed by the registry's Referrers API.

## Decision

### Attestations are DSSE referrers

`OciAttestationSource` implements `AttestationSource`. An attestation is a
referrer:
- its artifact type is `application/vnd.dsse.envelope.v1+json`
  (`DSSE_ARTIFACT_TYPE`);
- it has exactly one layer of that media type, holding one DSSE envelope.

`oras attach --artifact-type application/vnd.dsse.envelope.v1+json` produces
exactly this.

For a digest, one fetch:
1. lists `GET /v2/<repository>/referrers/<digest>?artifactType=...`;
2. reads each DSSE referrer's manifest;
3. downloads each manifest's single layer;
4. returns the envelopes.

Referrers of other types, such as other signature formats, are skipped and
never downloaded.

The source decides no trust. Admission verifies everything it returns,
exactly as with the memory source.

### Entra identity, exchanged for a pull token scoped to one repository

ACR authenticates in two steps:
1. **Exchange.** An Entra token for `ACR_SCOPE`
   (`https://containerregistry.azure.net/.default`) is posted to the
   registry's `/oauth2/exchange` for a refresh token. The Entra token comes
   from a `TokenSource`, such as `WorkloadIdentity` on AKS.
2. **Pull token.** The refresh token is posted to `/oauth2/token` for an
   access token scoped to `repository:<repository>:pull`.

The rules:
- **Where each credential goes.** The Entra token goes only to the exchange,
  and the pull token only to the registry API. Neither is ever sent to a
  blob host, and no registry password is stored.
- **Reuse.** A pull token is reused for `ACR_TOKEN_REUSE` (5 minutes),
  for at most `MAX_CACHED_TOKENS` (64) repositories.
- **A refusal drops the token.** A `401` or `403` from the registry forgets
  the token, so the next fetch exchanges a new one.
- **A brief exchange outage is absorbed.** While a reused token is valid, an
  outage of the token endpoints never reaches admission.
- **The source serves one registry.** An image in any other registry is
  refused as `Configuration` before anything is sent.

### Blob redirects reach only allowed hosts

ACR answers a blob download with a `307` to Azure Storage. The live run saw
`<region>managed<n>.blob.core.windows.net`. The source follows one redirect,
and only when the target is all of the following:
- HTTPS, with no credentials in the URL;
- a host allowed by `with_blob_hosts`: an exact host, or a suffix starting
  with `.`, such as `.blob.core.windows.net`.

The rules:
- **No credential.** The registry's credential is never sent to the blob
  host; the redirect URL carries its own short-lived signature.
- **Same roots.** The blob host is verified against the same trusted roots
  as the registry.
- **Anything else fails closed.** Another host, plain HTTP, a relative URL,
  or a second redirect makes the fetch fail as unavailable.

### Content is checked against its digest, and everything is bounded

- Every manifest and blob must match its descriptor's `sha256` digest and
  size. Only `sha256` with lowercase hex is accepted.
- The referrers answer must be an OCI image index: schema 2, at most
  `MAX_REFERRERS` (256) descriptors, and at most `MAX_REFERRERS_BYTES`
  (1 MiB).
- Each manifest must be at most `MAX_MANIFEST_BYTES` (64 KiB), and must:
  - be an OCI image manifest with the DSSE artifact type;
  - name this digest as its `subject`;
  - have exactly one DSSE layer.
- At most `MAX_ATTESTATIONS` (32) DSSE referrers are accepted, and each
  layer is at most `MAX_ATTESTATION_BYTES` (4 MiB). Both are checked from
  the descriptors, before anything is downloaded.
- A paged referrers answer (a `Link` header) is refused. One page that
  needs another holds more referrers than admission accepts.
- Each request has a deadline of `OCI_TIMEOUT` (10 s). The whole fetch,
  token exchange included, has a deadline of `DEFAULT_OCI_DEADLINE` (30 s).
- Cancellation is checked before every request.

### Every failure fails the whole fetch

Any failure fails the fetch, never a single envelope: a refused identity, an
unreachable registry, a non-success status, a malformed or oversized answer,
a digest mismatch, or a deadline. `AdmittedSandboxDriver` then rejects the
start as `attestations_unavailable`, audited, and the sandbox driver is
never called. `fetch` returns the sanitized `AzureError` kind, so the
deployment can tell an identity problem from an outage. No error, `Debug`
output, or log carries a token.

## Evidence

`crates/tahiti-oci/tests/oci_source.rs` runs against an in-process registry
over TLS. The registry has ACR's exchange and token endpoints, pull tokens
scoped to one repository, and a separate blob store its downloads redirect
to. The tests use the supply-chain tests' own fixtures and policy, and
cover:
- admission of a signed image through `AdmittedSandboxDriver`;
- unsigned, untrusted, and critical images refused before the driver;
- which request each credential reaches;
- skipped referrers of other types, and refused foreign registries;
- redirects:
  - followed to an allowed host without the credential;
  - refused for plain HTTP, a URL with credentials, a relative URL, and
    lookalike hosts, each a live server that must see no request;
- tampered blobs and manifests, misfiled referrers, and wrong layer types;
- malformed, oversized, crowded, and paged answers;
- refused identities, token reuse, and a refused token replaced;
- outage statuses, stalls within the request and fetch deadlines, and
  cancellation;
- configuration bounds and redaction.

Mutation testing removed each check in turn. All 20 mutants fail the tests.

`FAULT-REGISTRY-001` (`crates/tahiti-recovery/src/registry.rs`) fails the
registry with `503`, refuses the pull token with `401`, stalls blob
downloads, and serves a tampered blob. In each case:
- no sandbox starts during the outage, audited as `attestations_unavailable`;
- running sandboxes keep their status and destroy;
- the same image is admitted after recovery.

A live run (`runtime/evidence/oci-2026-11-21-acr-attestation-source.json`)
used a temporary Basic ACR, deleted afterwards:
- three signed envelopes and one decoy referrer were attached with ORAS;
- an Entra token was exchanged for a pull token;
- blob downloads were followed to `*.blob.core.windows.net`;
- exactly the three envelopes were fetched, and the image was admitted
  under the operator key;
- an identity that was not an Entra token was refused as `Unauthenticated`.

Reproduce with:

```sh
./tests/oci_source_contract.sh
cargo test -p tahiti-oci --all-features
```

## Consequences

- **Attaching attestations is a release step.** A release signs each
  attestation as a DSSE envelope with an operator key in the trust policy,
  then attaches it to the image digest as a DSSE referrer. CI still signs
  only its own evidence (ADR-044).
- **The identity needs pull.** The admission identity needs `AcrPull`, or
  `Container Registry Repository Reader` on an ABAC registry, on the
  registries named in the trust policy. One source serves one registry.
- **No fallback for registries without the Referrers API.** The OCI
  referrers tag schema is not read. A registry without the API answers
  `404`, and admission fails closed. ACR supports the API on every SKU.
- **Latency.** Each fetch makes about three requests per attestation plus the
  token exchange, each on its own connection. The live run took about
  4.8 s from outside Azure. Admission happens once per sandbox start.
