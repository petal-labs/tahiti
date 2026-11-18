# ADR-037: Quarantined browser downloads

- Status: Accepted
- Date: 2026-11-17

## Context

A browser download is untrusted content chosen by a remote page. A file name
it suggests can be hostile (`../../.bashrc`). Its size and its origin are the
server's choice, it may be malware, and a transfer can stop halfway. Left to
itself, Chromium saves downloads to `$HOME/Downloads`, and in Tahiti `$HOME`
is the encrypted browser profile (ADR-032). Downloads must never become
ordinary workspace content before they are quarantined and scanned. ADR-031
already provides the trusted publication boundary: descriptor-relative
copying, an immutable quarantine, scanning, audit, and an atomic,
checksum-addressed artifact store. Its "browser downloads" non-goal is
resolved here.

## Decision

### Where downloads go

- Downloads are disabled unless a broker is configured with
  `with_downloads(BrowserDownloads)`. Without it, the broker sets Chromium's
  download behavior to `deny` before any page loads, so nothing is ever
  written to the profile's default folder.
- With downloads configured, each session gets a private, `0700` directory
  under a broker-only root. The root is absolute, canonical, and never a
  workspace or profile.

  The broker sets `Browser.setDownloadBehavior` to `allowAndName` with that
  directory, so Chromium saves each download under a browser GUID, validated
  as `[A-Za-z0-9-]{1,64}`. The suggested file name is never used. The
  directory is removed when the session stops or the broker drops.

### What may download (`DownloadGate`)

- **Approved origins.** A `DownloadPolicy` lists exact `https://host` origins
  per tenant and workspace, at most 256 entries. On `downloadWillBegin`, the
  download URL's origin must be listed, or the download is cancelled before
  any byte is accepted (`unapproved_origin`).
  - A `blob:` URL is judged by the origin that created it.
  - Anything else, such as `data:` or plain `http:`, has no origin and is
    refused.
  - The ADR-034 same-origin rule still applies to downloads that start from
    a navigation.
- **Size.** Each download is capped at a configured limit of at most 1 MiB,
  the artifact maximum. Every `downloadProgress` event checks the announced
  total and the bytes received; a transfer that exceeds the limit is
  cancelled (`too_large`).
- **Count.** At most 64 downloads per session. The first download past the
  limit is recorded as `limit_exceeded`; any later one is cancelled without
  being tracked. Each tracked download records at most one start and one
  outcome, so the outcome is never dropped and the state stays bounded.
- **Interruption.** A transfer that stops is recorded as `interrupted`.
- **Continuous enforcement.** The CDP reader thread applies these rules to
  each `Browser.download*` event as it arrives, and sends
  `Browser.cancelDownload` itself over the shared, serialized command pipe. A
  page can start or stream a download after an action returns, and no broker
  call needs to be running for the cap to hold. The reader never blocks on
  undelivered replies: they queue in an unbounded channel under a 64 MiB
  byte budget. If a page floods events past that budget while the broker is
  idle, the session fails closed (`browser_unavailable`) and enforcement
  continues. An idle session therefore
  holds at most one progress interval past the cap for each download; the
  broker collects the recorded outcomes on the next action or
  `list_downloads`.
- **Disk bound.** On disk, a session holds at most 64 downloads, each near the
  cap. Deployments should still place the download root on a size-limited
  filesystem, such as a tmpfs or a quota, as defense in depth against a
  browser defect.

The same gate drives the fake browser in contract tests, so those tests
exercise the same rules.

### From completed file to artifact

A completed download goes through these steps:

1. **Digest.** The broker reads the file without following links:
   `O_NOFOLLOW`, exactly one link, a regular file, bounded by the size limit.
2. **Publish.** The broker passes the file to `ArtifactDownloadPublisher`.
   That is `tahiti-artifacts`'s `ArtifactPublisher`, opened on the session's
   download directory, using the download ID as the idempotency key. The
   publisher re-applies its own descriptor-relative checks and pins the
   digest, then quarantines the bytes immutably, scans them, audits, and
   atomically stores the checksum-addressed artifact with provenance: size,
   scanner, scanner version, policy version, publication time, and one-way
   workspace and source bindings.
3. **Record the outcome.** Each download has one of these states:

| State | When |
| --- | --- |
| `downloading` | started, not yet complete |
| `published` | clean, stored immutably; reports checksum and provenance |
| `quarantined: malware` | the scanner flagged it; never published |
| `quarantined: scan_unavailable` or `publish_unavailable` | scanner, quarantine, store, audit, or clock outage; retried on the next action or `list_downloads`, idempotently |
| `blocked: unapproved_origin`, `too_large`, `interrupted`, `limit_exceeded`, or `invalid_file` | refused; for `invalid_file`, the file was a symlink, special file, hard link, partial, or did not match its digest |

4. **Clean up.** The raw file is deleted as soon as the outcome is final; it
   is kept only while a retry is pending. Partial files (`.crdownload`) are
   always deleted, and links are removed, never followed.

### Reporting and audit

- Each action's `action_completed` result lists the downloads it changed.
  `list_downloads` reports every download in the session and retries pending
  publications. Summaries contain the opaque `bdl_` ID, the origin, and the
  state. They never contain bytes, GUIDs, paths, or suggested names.
- The browser audit records `download_started`, `download_blocked`,
  `download_quarantined`, and `download_published`, each with the
  `download_id`. A published record also carries the `artifact_id`, which is
  the `sha256:` checksum the artifact audit records for the same object; that
  is how the two audit streams correlate.
- If a browser audit record cannot be written, the action fails closed.

### Other changes

A navigation that turns into a download never commits a new document, so a
`downloadWillBegin` event now completes an action's wait for navigation.

## Verification

- `tests/browser_downloads.rs` covers:
  - a clean file is published, its checksum matches the immutable object,
    its provenance is reported, the action result reports it, and the browser
    and artifact audits correlate on `artifact_id`;
  - malware is quarantined and never stored;
  - oversized, unapproved-origin, and interrupted downloads are blocked
    before any scan, and leave no residue;
  - a symlink to a broker secret is refused before scanning, and the target
    is untouched;
  - a scanner outage stays quarantined, then publishes exactly once after
    recovery;
  - a broker without downloads denies them in the browser;
  - policy and configuration validation.

  Every test checks that neither the download area nor the workspace keeps
  any file.
- `tests/downloads_live.rs` runs real Chromium through the egress proxy:
  - a CSV download with a hostile `Content-Disposition` name is published,
    with a matching checksum, and the name is never used on disk;
  - an EICAR fixture is quarantined;
  - a file twice the size limit is blocked;
  - a download from an egress-allowed origin that is not in the policy is
    blocked;
  - no raw or partial file remains, and the audits correlate;
  - a slow, chunked, unsized 4 MiB stream that continues after its action
    returns is cancelled near the 64 KiB cap while the broker is idle, and is
    recorded as `too_large`.

## Consequences

Browser downloads reach agents only as scanned, immutable, checksum-addressed
artifacts with provenance, through the same publication boundary as
workspace files. Archives, multi-file downloads, files above the artifact
maximum, and quarantine remediation remain out of scope (ADR-031).
