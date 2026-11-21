# ADR-044: Image supply-chain admission and evidence

- Status: Accepted
- Date: 2026-11-19
- Amended: 2026-11-21 (an OCI registry attestation source, ADR-055, issue #157)

## Context

Until now, a sandbox could start from any image string, including a mutable
tag. Nothing checked who built the image, from what, or with what known
vulnerabilities, and a known-bad image could not be revoked. ADR-005
requires digest-pinned images, and ADR-010 makes supply-chain verification a
release boundary.

## Decision

### Admission before any sandbox starts

`tahiti-supply-chain` decides whether an image may run.
`AdmittedSandboxDriver` wraps a sandbox driver:
- It gates `create` and `create_leased` on admission, so no sandbox starts
  from an image that fails it.
- It passes `status` and `destroy` through unchanged. Revoking an image
  never prevents stopping or cleaning up its sandboxes.
- It fetches attestations from an `AttestationSource`, such as the image's
  OCI referrers. The source never decides trust.
- If the source fails, admission fails closed with `attestations_unavailable`.
- Cancellation is checked before the fetch and before the driver acts.

An image is admitted only when every check below passes, in this order:
1. **Bounded input.** At most 32 attestations, each at most 4 MiB.
2. **Digest pinned.** The reference has the form
   `registry/path@sha256:<64 lowercase hex>`.
   - A tag is refused as `mutable_reference`, even beside a digest, because
     naming a tag means trusting a name rather than the bytes.
   - Other algorithms, uppercase, and malformed names are refused as
     `invalid_reference`.
3. **Allowed repository.** The repository must be named exactly in the policy.
   There are no wildcards and no prefix matching.
4. **Not revoked.** The digest must not be in the policy's revocation list.
5. **Signed.** At least one attestation must be all of the following:
   - a DSSE envelope of type `application/vnd.in-toto+json`;
   - signed with Ed25519 (`verify_strict`) by a trusted, unrevoked key, over
     the DSSE pre-authentication encoding;
   - an in-toto Statement v1 whose subject is exactly this digest.

   Anything else, including malformed input, a valid signature by an
   untrusted key, or a statement about another digest, proves nothing and is
   ignored.
6. **Provenance.** A SLSA provenance v1 statement whose
   `runDetails.builder.id` is an allowed builder.
7. **SBOM.** A signed CycloneDX 1.x SBOM.
8. **Fresh scan.** A signed in-toto vulnerability scan (`vulns/v0.1`).
   - The newest readable `scanFinishedOn` is used.
   - It must be at most `max_scan_age_seconds` old.
   - A scan time in the future, or one that cannot be read, is `stale`.
9. **No prohibited critical finding.** A finding is critical when its score
   is `CRITICAL` or a CVSS score of at least 9.0. An unreadable score counts
   as critical. A critical finding is admitted only under an unexpired waiver
   for that digest and that vulnerability ID.

### Trust policy

`TrustPolicy` is a versioned JSON document (`version: 1`) with an
operator-assigned `revision`. It holds:
- the trusted keys, as key ID and Ed25519 public key;
- the allowed repositories and builders;
- the revoked digests and key IDs;
- the maximum scan age;
- any waivers, each with a mandatory expiry.

Decoding is strict:
- the version is probed first;
- unknown fields and trailing data fail;
- every list is bounded and duplicate-free;
- a revoked key must be a known key;
- the maximum scan age must be between 1 second and 30 days.

### Revocation and updates

`ImageAdmission::update_policy` swaps in a strictly newer revision. A rollback
fails with `policy_rollback`. Each decision reads one policy snapshot, so a
concurrent update never mixes two revisions.

Revoking a digest stops new starts at once. `revalidate` re-checks a running
image against the current policy, refusing it when its repository is no
longer allowed, its digest is revoked, or all its signers are revoked, so the
operator can stop it.

### Errors and audit

Errors use a versioned envelope, `{"version": 1, "code", "message"}`, with
stable codes and static messages. The driver reports any rejection as
`DriverErrorCode::ImageRejected`, with the protocol code `forbidden`. The
audit records the reason.

Every decision is recorded before it takes effect. The record holds:
- the repository and digest;
- the policy revision;
- the signer key IDs relied on;
- the reason.

If the audit fails, the result is `audit_unavailable`, and no image is
admitted.

### CI evidence

The **Supply-chain evidence** job runs on every build:
- `scripts/install-supply-chain-tools.sh` installs the pinned tools.
- `scripts/supply-chain-evidence.sh` produces:
  - a CycloneDX SBOM for each Rust workspace crate, using cargo-cyclonedx;
  - a CycloneDX SBOM for each Go module, using cyclonedx-gomod;
  - the egress-probe image, built and archived, with a Trivy image SBOM and
    a full vulnerability report;
  - a manifest with the commit, the image ID, the tool versions, and every
    file's SHA-256.
- The job fails on a CycloneDX document that is invalid, a missing crate
  SBOM, or a fixable critical vulnerability in the image.
- The evidence is retained for 90 days as an artifact (ADR-010).

The **Supply-chain signed provenance** job runs only on pushes to `main`,
with read-only permissions. `tahiti-provenance sign` works in four steps:
1. **Check the key.** It refuses a `TAHITI_PROVENANCE_SIGNING_KEY` that is
   not the key in `security/provenance/ci-signing-key.json`.
2. **Check the evidence.** It re-hashes every evidence file and refuses any
   that does not match the manifest.
3. **Sign.** It signs an in-toto SLSA provenance v1 statement in a DSSE
   envelope, with Ed25519, the same format admission verifies. The
   statement's subjects are every evidence file and the manifest. Its
   builder is this repository's CI workflow at the ref, and it records the
   commit and the run.
4. **Verify.** It verifies its own output against the committed public key.

The signed provenance is retained as a second artifact. Anyone can check
evidence with
`tahiti-provenance verify <evidence dir> security/provenance/ci-signing-key.json <provenance>`.
Verification fails on any changed, missing, or extra file, on a different
key, or on another builder.

GitHub artifact attestations were tried first. They are not available for
this private repository on its current plan, so CI signs with its own key
instead.

## Evidence

The tests live in `crates/tahiti-supply-chain/tests`:
- **`image_admission.rs`:**
  - an approved signed digest is admitted and audited;
  - mutable tags and malformed references are refused;
  - unsigned, untrusted-key, wrong-key-ID, wrong-digest, tampered,
    wrong-payload-type, and garbage attestations are refused;
  - missing provenance, a foreign builder, a missing or non-CycloneDX SBOM,
    and a missing, stale, future, or unreadable scan are refused;
  - critical findings are refused unless waived, and an expired waiver, a
    waiver for another digest, and an uncovered second finding are refused;
  - digest, key, and repository revocation apply to new starts and to
    revalidation, and rollback is refused;
  - policy decoding is strict and bounded;
  - attestation bounds are enforced;
  - errors and audit are versioned and fail closed;
  - concurrent admissions each see one policy revision.
- **`admitted_driver.rs`:**
  - an approved signed digest starts through the driver, including leased
    creates;
  - a rejected image never reaches the driver;
  - an unavailable attestation source and cancellation fail closed;
  - revocation never blocks status or destroy.

Mutation testing broke each check in turn. All 25 mutants fail the tests.

Reproduce with:

```sh
./tests/supply_chain_contract.sh
cargo test -p tahiti-supply-chain --all-targets
./scripts/install-supply-chain-tools.sh <tool dir>
PATH=<tool dir>/bin:$PATH ./scripts/supply-chain-evidence.sh <evidence dir>
```

## Consequences

- **One way to start.** A sandbox starts only from a digest that an operator
  key vouches for. Changing what may run is a reviewed policy revision.
- **The base image's unfixed critical.** The probe image's Debian base has a
  critical finding with no fix yet. CI admits it under `--ignore-unfixed`,
  but admission rejects it unless the operator waives it with an expiry.
- **Attestation source.** ADR-055 adds `OciAttestationSource`, which reads
  DSSE attestations from an image's OCI referrers in Azure Container
  Registry.
- **Not wired yet.**
  - CI signs provenance for its evidence, not attestations for
    deployable images. Signing release images for admission is a release
    process step.
  - Cosign/Sigstore interoperability is a follow-up.
- **Scan freshness.** An admitted image must be rescanned and its scan
  attestation re-signed within the scan age to keep starting.
