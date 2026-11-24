# ADR-061: Release images, the Go client module, and Sigstore

- Status: Accepted
- Date: 2026-11-23

## Context

Admission (ADR-044) starts a sandbox only from a digest that a trusted key
vouches for with SLSA provenance, a CycloneDX SBOM, and a fresh scan, read
from the image's OCI referrers (ADR-055). Tahiti's own images were not
published that way. CI signs provenance for its evidence, not attestations
for deployable images. Until now, no release of the service image
(`deploy/images/tahiti`) or the guest image (`deploy/images/guest`) could
pass Tahiti's own admission.

The Go client (ADR-038) had no release either. `integrations/petalflow`
imports it through a `replace` directive, and code outside this repository
had no version to require (release blocker B4, issue #144).

ADR-044 also left open whether Tahiti should interoperate with
Cosign/Sigstore.

## Decision

### A dedicated release key

Release images are signed by `tahiti-release`, an Ed25519 key that is
separate from the CI evidence key (`tahiti-ci-provenance`):
- Its public half is `security/release/release-signing-key.json`.
- It is bound to one builder, `RELEASE_BUILDER_ID`
  (`https://github.com/petal-labs/tahiti/scripts/release-images.sh@v1`).
- The seed is generated with `tahiti-provenance generate-key`. It is held
  by the release operator in an owner-only file, and is never committed,
  passed in the environment, or printed.

Revoking one key never revokes the other. A compromised CI secret cannot
mint admissible images, and a compromised release key cannot forge CI
evidence.

### The release trust policy

`release_trust_policy` builds the policy that admits release images
under a registry, from the committed key document:
- It trusts the release key only.
- It allows exactly `<registry>/tahiti` and `<registry>/tahiti-guest`.
- It allows exactly the release builder.
- Its maximum scan age is 30 days (`RELEASE_MAX_SCAN_AGE_SECONDS`), the most a
  trust policy allows.
- It revokes nothing, and waives only what the operator names.

A waiver (`ReleaseWaiver`) names one vulnerability in one release image
digest, until an expiry date at most 90 days away
(`RELEASE_MAX_WAIVER_SECONDS`). The operator gives it as
`--waive tahiti-guest:CVE-2023-45853@2026-12-31`, and the script binds it to
the digest it just built. A waiver for another digest, image, or registry, an
expiry in the past or too far away, or a malformed vulnerability ID is
refused. Waivers are recorded in `trust-policy.json` and `release.json`.

The generator validates its own output with `TrustPolicy::from_json`, and
refuses a key document for another builder. Revocation is a later revision
that the operator edits by hand, as for any policy (ADR-044).

### Release image bases

The first release run refused the service image. Its `debian:bookworm-slim`
base carries CVE-2023-45853, a critical finding in `zlib1g`, which Debian
marks `will_not_fix`. The flaw is in MiniZip, which Debian's package does not
build, so no update will clear it.

- **The service image** runs on `gcr.io/distroless/cc-debian12:nonroot`,
  pinned by digest. The binary links only glibc and libgcc. The base has no
  shell or package manager, and no critical finding: 2 high findings against
  Debian's 37. Its readiness probe is a TCP check, so nothing needs a shell.
- **The guest image** stays on `debian:bookworm-slim`. Workload images build
  `FROM` it (ADR-058) and need its shell and package manager. Each release
  waives CVE-2023-45853 for the guest digest, with an expiry.

### An operator release script

`scripts/release-images.sh release <registry> <revision> <out-dir>` is the
only way to publish a release image. It needs only Docker, Git, jq, and
Cargo, because BuildKit, Trivy, and ORAS run as containers pinned by version
and digest. It runs on Bash 3.2 and later.

1. **Clean source.** It refuses uncommitted changes and builds from
   `git archive` of `HEAD`, so only committed files reach the build. The
   signer, `tahiti-provenance`, is built from the same tree.
2. **Reproducible build.** Each image is built twice, both times with
   `--no-cache`, on a dedicated BuildKit builder:
   - `SOURCE_DATE_EPOCH` is the commit time, and `rewrite-timestamp=true`
     clamps every file time to it;
   - BuildKit's own provenance and SBOM are off, because they embed
     run-specific data;
   - one build is exported as an OCI layout, the other is pushed, tagged
     with the commit;
   - if the two digests differ, the script stops before attesting, so the
     pushed image can never be admitted.
3. **Scan the exact bytes.** Trivy scans the OCI layout, whose single
   manifest must be the pushed digest. It writes a CycloneDX SBOM and a
   schema-2 JSON report.
4. **Sign.** `tahiti-provenance attest-image` signs three in-toto
   statements about exactly the digest:
   - **SLSA provenance v1:** the release build type and builder, the source
     commit, and the image's Containerfile;
   - **the CycloneDX SBOM**, unchanged;
   - **a `vulns/v0.1` scan:** every Trivy finding, with Trivy's severity,
     and the time the scan finished.

   Before writing anything, it admits the three envelopes under the release
   policy, waivers included. An image with an unwaived critical finding is
   never attached. The Trivy reports are kept in the output directory either
   way, and the critical findings are printed, so a refused release shows
   why.
5. **Attach and read back.** Each envelope becomes a DSSE referrer
   (`application/vnd.dsse.envelope.v1+json`), the layout ADR-055 reads. The
   script then lists and pulls the referrers the registry actually serves,
   and `tahiti-provenance admit-image` admits the image from them.

`release-images.sh attest <image@digest> <commit> <revision> <out-dir>`
rescans a published image and attaches a fresh signed set, before its scan
exceeds the maximum age.

The script never runs a function inside a command substitution, where
Bash ignores `set -e`. An earlier draft did, and the end-to-end run caught
it continuing after a failed scan.

### The Go client module

The module `github.com/petal-labs/tahiti/protocol/go` is released as the tag
`protocol/go/v<protocol version>`. Its first release is `protocol/go/v1.7.0`,
for protocol 1.7.0. Outside code requires it with no `replace` directive.
Because the repository is private, consumers set `GOPRIVATE` and fetch it
from GitHub with credentials (`docs/api-contracts.md`).

`tests/go_module_release_contract.sh` proves the tag is importable before it
is pushed:
1. It checks that the module path is right, that it has no `replace` and no
   nested module, and that an existing tag names this exact tree.
2. It builds the module zip the tag would serve, from the committed tree.
3. It serves that zip from a `file://` module proxy, with every other module
   coming from the public proxy and checksum database.
4. It compiles and vets an outside module against it, with no `replace`.

`integrations/petalflow` keeps its `replace`. It is part of this repository
and must test the client at the same commit. Go workspaces were tried
instead. A workspace still fetches the `go.mod` of a workspace module's
*required* version from the origin, so it fails until the tag exists and CI
can read this private repository.

The tag is pushed by a maintainer after the release commit merges. A tag
cannot be moved once the module proxy has seen it, so the next change to the
module needs a new protocol version.

### Sigstore: keyed DSSE, no keyless signing, no transparency log

Tahiti keeps its own format: in-toto statements in DSSE envelopes, signed
with Ed25519 keys named in the trust policy, and stored as OCI referrers.
It does not adopt keyless Sigstore (Fulcio certificates and Rekor
transparency-log proofs):

- **Privacy.** Rekor is public. Keyless signing would publish this private
  repository's image digests, workflow identity, and release cadence.
- **Fail closed without the internet.** Admission verifies offline against
  the policy. Keyless verification depends on Fulcio roots and Rekor
  inclusion proofs, which add dependencies that can fail.
- **Revocation.** Keys and digests are revoked by policy revision
  (ADR-044). Keyless identities have no equivalent short of policy on
  certificate claims.

The envelopes are standard DSSE, so Sigstore's tools can still check them
by key. `cosign verify-blob-attestation --key <release PEM> --signature
<envelope> <manifest>` verifies each release envelope against the image
manifest's own bytes, subject digest included. It refuses another key, and
another blob.

The PEM is the release public key as a standard `PUBLIC KEY` (SPKI) block.
`cosign verify-attestation` does not discover Tahiti's referrers on an
image. It looks for its own `.att` tags or Sigstore bundles, so Tahiti does
not publish those.

## Evidence

`cargo test -p tahiti-supply-chain --test release_images` covers:
- the committed key yields a valid release policy;
- both signed release images start through `AdmittedSandboxDriver`;
- unsigned, untrusted-key, tag-only (with or without a digest), revoked
  digest, and revoked key are refused;
- a critical finding is refused, and a waiver admits only its own finding,
  for its own digest, until its expiry;
- malformed SBOMs, scan reports, scan times, commits, waivers, builders, and
  registries are refused.

`runtime/evidence/local-2026-11-23-release-images.json` records a full
release on Docker Desktop against two local registries, one with
authentication. The run covered:
- the reproducibility check in both runs;
- admission from the referrers the registry served;
- the rescan path;
- each refusal, run against the published images;
- no process argument holding the registry password;
- cosign verification by key;
- the distroless service image running.

The run also found three defects in earlier drafts of the script, which are
now fixed and guarded by `tests/release_images_contract.sh`:
- a scan failure that did not stop the script;
- a tarred layout Trivy cannot read;
- ORAS flags that differ for `copy`.

`tests/go_module_release_contract.sh` compiles an outside module against the
module zip for `protocol/go/v1.7.0`. Both contracts run in CI.

Reproduce with:

```sh
cargo test -p tahiti-supply-chain --test release_images
./tests/release_images_contract.sh
./tests/go_module_release_contract.sh
TAHITI_RELEASE_PLATFORM=linux/arm64 TAHITI_RELEASE_SIGNING_KEY_FILE=<throwaway seed> \
  ./scripts/release-images.sh release localhost:5055/tahiti-release 1 <out dir> \
  --waive tahiti-guest:CVE-2023-45853@<YYYY-MM-DD>
```

The last command needs a clean commit whose
`security/release/release-signing-key.json` names the throwaway key, and a
local registry on port 5055.

## Consequences

- **Admissible releases.** A release image is admitted by the same code,
  under the same kind of policy, as any workload image. Nothing is special
  about Tahiti's own images.
- **30-day scans.** A release image keeps starting only while its scan is
  at most 30 days old. Operators re-attest each running release monthly.
  Automating that is #187.
- **Critical findings stop a release.** Only a named, expiring, per-digest
  waiver lets one through. The guest's zlib finding needs a waiver at every
  release, and again at least every 90 days, until Debian's base drops it or
  the guest moves to another base.
- **The release is manual.** No CI credential can publish an admissible
  image. Moving the release into CI later needs a federated registry
  identity and a key held outside GitHub.
- **Untagged retention.** Images are tagged with their commit, so registry
  retention policies for untagged manifests never delete them.
