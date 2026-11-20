# ADR-051: Artifact quarantine, Defender scanning, and publication in Azure

- Status: Accepted
- Date: 2026-11-20

## Context

ADR-031 publishes workspace output through three boundaries: an immutable
quarantine, a malware scanner, and an artifact store that creates a
content-addressed object and an idempotency receipt together. Each had only
an in-memory implementation (release blocker B2, issues #143 and #155).

## Decision

### Quarantine: write-once blobs

- `BlobArtifactQuarantine` stores each quarantine entry as
  `quarantine/<id>`, where the ID is the publisher's 64-hex binding. It is
  created with `If-None-Match: *`. Staging the same ID again with the same
  bytes is idempotent; with different bytes it is a `Conflict`.
- A larger entry than `MAX_ARTIFACT_BYTES` (1 MiB) is refused.

### Scanner: Defender for Storage's verdict on those exact bytes

- Defender for Storage on-upload malware scanning scans each quarantine blob
  and writes the verdict to the blob's `Malware Scanning scan result` index
  tag. `DefenderScanner` waits for that tag up to its deadline, from 1
  second to 15 minutes, and checks cancellation as it waits.
- The verdict counts only for the bytes the publisher staged. The scanner
  first reads the blob and requires exactly the quarantined bytes. After
  the verdict it reads the blob again and requires the same entity tag. A
  blob replaced while the scanner waits is refused.
- Only `No threats found` is clean, and only `Malicious` is malware. Every
  other value is no verdict: `Not scanned`, `Scan aborted`, `Scan timed
  out`, an error, a missing tag, a timeout, or a cancellation. With no
  verdict the publisher reports `ScannerUnavailable`, which is retry-safe,
  and the artifact stays in quarantine.
- Reports name the scanner `defender-for-storage`, version
  `malware-scanning`.

### Store: a content-addressed object, then a write-once receipt

- Two blobs cannot be created atomically, so `BlobArtifactStore` orders
  them:
  1. If the publication's receipt exists, it decides. A receipt binding the
     same publication returns its original artifact, timestamp included. A
     receipt binding anything else is a `Conflict`. A malformed receipt
     fails closed.
  2. The object `objects/sha256/<hex>` is written with `If-None-Match: *`.
     If it already exists, its bytes must equal the publication's;
     otherwise the result is `Integrity`.
  3. The receipt `receipts/<id>.json` is written with `If-None-Match: *`.
     If a concurrent publish won, its receipt decides, as in step 1.
- A crash between steps 2 and 3 leaves an unreferenced object, never a
  receipt that names nothing. Because the object is content-addressed, the
  retry's step 2 is harmless. This gives ADR-031's "retry observes the
  receipt or creates both" without a transaction.
- `PublishedArtifact` now serializes for the receipt, and deserializes only
  after every field is validated. A golden test pins the receipt schema.
- The artifact container carries a time-based immutability policy, so
  published objects and receipts cannot be rewritten or deleted.

## Consequences

- Publication waits for Defender's verdict. That latency is set by
  Defender, not Tahiti, and the deadline bounds it.
- Defender is enabled per storage account. Everything uploaded to that
  account is scanned and billed per GB, including published objects and
  receipts.
- Anyone who can write index tags on the quarantine container can forge a
  verdict. `Storage Blob Data Contributor` can neither read nor write tags.
  Among built-in data roles only `Storage Blob Data Owner` has tag access,
  and it can write as well as read. So the publishing identity gets
  Contributor plus a custom role holding only
  `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read`.
  The guest never has a storage credential.
- On-upload malware scanning needs the `Microsoft.EventGrid` resource
  provider on the subscription. A blob uploaded before scanning is active
  never gets a verdict, and stays in quarantine.
- A live run with Defender for Storage
  (`runtime/evidence/azure-2026-11-20-artifact-publication.json`)
  published a clean file after a 2.5 s verdict wait and refused EICAR as
  malware after 1.6 s. A retry returned the same receipt. That run found
  the tag-read role requirement above.
- `FAULT-ARTIFACT-001` covers a store outage and a missing verdict.
