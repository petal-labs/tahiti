//! Quarantined browser downloads (ADR-037).
//!
//! Chromium saves downloads only into a broker-owned, per-session directory
//! under broker-chosen GUID names. Origin and size are enforced while the
//! transfer runs; a completed file is published only through the
//! `tahiti-artifacts` quarantine, scan, and immutable store (ADR-031).
//! Downloads never enter the workspace or the browser profile.

use std::{
    collections::BTreeSet,
    fmt, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustix::fs::{Mode, OFlags, openat};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tahiti_artifacts::{
    ArtifactAuditSink, ArtifactError, ArtifactErrorCode, ArtifactPublishRequest, ArtifactPublisher,
    ArtifactQuarantine, ArtifactScanner, ArtifactScope, ArtifactStore, MAX_ARTIFACT_BYTES,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::CancellationToken;
use tahiti_manager::Clock;

use crate::{BrowserError, NavigationUrl};

/// Most download records one session keeps.
pub const MAX_SESSION_DOWNLOADS: usize = 64;
const MAX_POLICY_ENTRIES: usize = 256;
const MAX_GUID_BYTES: usize = 64;
const DIRECTORY_MODE: u32 = 0o700;

/// Exact https origins each tenant and workspace may download from.
#[derive(Clone)]
pub struct DownloadPolicy {
    entries: BTreeSet<(String, String, String)>,
}

impl DownloadPolicy {
    /// Builds a bounded policy of `(tenant, workspace, origin)` entries.
    ///
    /// # Errors
    ///
    /// Rejects malformed scopes, origins that are not exactly `https://host`,
    /// duplicates, and more than 256 entries.
    pub fn try_new<T, W, O>(
        entries: impl IntoIterator<Item = (T, W, O)>,
    ) -> Result<Self, BrowserError>
    where
        T: AsRef<str>,
        W: AsRef<str>,
        O: AsRef<str>,
    {
        let mut policy = BTreeSet::new();
        for (tenant, workspace, origin) in entries {
            let (tenant, workspace, origin) =
                (tenant.as_ref(), workspace.as_ref(), origin.as_ref());
            IdentityBinding::new(
                "spiffe://tahiti.policy/downloads",
                tenant,
                workspace,
                "policy",
            )
            .map_err(|_error| BrowserError::invalid_request())?;
            let exact = NavigationUrl::parse(origin).is_ok_and(|url| url.origin() == origin);
            if !exact
                || policy.len() >= MAX_POLICY_ENTRIES
                || !policy.insert((tenant.to_owned(), workspace.to_owned(), origin.to_owned()))
            {
                return Err(BrowserError::invalid_request());
            }
        }
        Ok(Self { entries: policy })
    }

    pub(crate) fn origins_for(&self, tenant: &str, workspace: &str) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|(entry_tenant, entry_workspace, _)| {
                entry_tenant == tenant && entry_workspace == workspace
            })
            .map(|(_, _, origin)| origin.clone())
            .collect()
    }
}

impl fmt::Debug for DownloadPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DownloadPolicy { redacted: true }")
    }
}

/// What one browser may download: enforced by the browser process while a
/// transfer runs, before any byte is published.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadGate {
    origins: BTreeSet<String>,
    max_bytes: u64,
    directory: PathBuf,
}

impl DownloadGate {
    /// A gate for unit tests of the browser's download enforcement.
    #[cfg(test)]
    pub(crate) fn for_test(origins: &[&str], max_bytes: u64) -> Self {
        Self {
            origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
            max_bytes,
            directory: PathBuf::from("/nonexistent"),
        }
    }

    /// The session's private download directory; Chromium writes only here.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// The origin a download URL counts as, if it may be judged at all.
    /// `blob:` URLs belong to their creator's origin; anything else that is
    /// not a valid https URL has no origin and is refused.
    #[must_use]
    pub fn origin_of(url: &str) -> Option<String> {
        let url = url.strip_prefix("blob:").unwrap_or(url);
        NavigationUrl::parse(url)
            .ok()
            .map(|url| url.origin().to_owned())
    }

    #[must_use]
    pub fn admits(&self, origin: Option<&str>) -> bool {
        origin.is_some_and(|origin| self.origins.contains(origin))
    }
}

/// Why a download was stopped before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadBlock {
    UnapprovedOrigin,
    TooLarge,
    Interrupted,
    LimitExceeded,
}

/// A download lifecycle event reported by the browser process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownloadEvent {
    /// The browser began a download from `origin` (if it had one).
    Started {
        guid: String,
        origin: Option<String>,
    },
    /// The file at `<directory>/<guid>` is complete.
    Completed { guid: String },
    /// The transfer was refused or stopped; any partial file may remain.
    Blocked { guid: String, reason: DownloadBlock },
}

pub(crate) fn valid_guid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_GUID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// A published download: its immutable, checksum-addressed artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DownloadArtifact {
    artifact_id: String,
    size: u64,
    scanner: String,
    scanner_version: String,
    policy_version: String,
    published_at_unix_ms: u64,
}

impl DownloadArtifact {
    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn scanner(&self) -> &str {
        &self.scanner
    }

    #[must_use]
    pub fn scanner_version(&self) -> &str {
        &self.scanner_version
    }

    #[must_use]
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    #[must_use]
    pub const fn published_at_unix_ms(&self) -> u64 {
        self.published_at_unix_ms
    }

    /// Checks bytes from the artifact store against the published checksum.
    #[must_use]
    pub fn verify(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && sha256(bytes) == self.artifact_id
    }
}

/// Where a download is in its lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DownloadState {
    Downloading,
    Published(DownloadArtifact),
    /// Held back after scanning (`malware`) or while scanning or storage is
    /// unavailable (`scan_unavailable`, `publish_unavailable`; retried).
    Quarantined {
        reason: String,
    },
    /// Refused before publication; nothing was kept.
    Blocked {
        reason: String,
    },
}

/// What the caller learns about one download; never its bytes or the
/// browser's internal identifiers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DownloadSummary {
    download_id: String,
    origin: String,
    #[serde(flatten)]
    state: DownloadState,
}

impl DownloadSummary {
    pub(crate) const fn new(download_id: String, origin: String, state: DownloadState) -> Self {
        Self {
            download_id,
            origin,
            state,
        }
    }

    #[must_use]
    pub fn download_id(&self) -> &str {
        &self.download_id
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    #[must_use]
    pub const fn state(&self) -> &DownloadState {
        &self.state
    }
}

/// Publishes one completed download through the artifact boundary.
pub trait BrowserDownloadPublisher: Send + Sync {
    /// Quarantines, scans, audits, and immutably publishes `root/file_name`.
    ///
    /// # Errors
    ///
    /// Returns the artifact boundary's classified error.
    fn publish(
        &self,
        authorization: &AuthorizationContext,
        root: &Path,
        file_name: &str,
        expected_sha256: &str,
        idempotency_key: &str,
        cancellation: &CancellationToken,
    ) -> Result<DownloadArtifact, ArtifactError>;
}

/// `BrowserDownloadPublisher` over the `tahiti-artifacts` components.
pub struct ArtifactDownloadPublisher<Q, S, A, K> {
    policy_version: String,
    quarantine: Q,
    scanner: S,
    artifacts: A,
    clock: K,
    audit: Arc<dyn ArtifactAuditSink>,
}

impl<Q, S, A, K> ArtifactDownloadPublisher<Q, S, A, K> {
    #[must_use]
    pub fn new(
        policy_version: impl Into<String>,
        quarantine: Q,
        scanner: S,
        artifacts: A,
        clock: K,
        audit: Arc<dyn ArtifactAuditSink>,
    ) -> Self {
        Self {
            policy_version: policy_version.into(),
            quarantine,
            scanner,
            artifacts,
            clock,
            audit,
        }
    }
}

impl<Q, S, A, K> fmt::Debug for ArtifactDownloadPublisher<Q, S, A, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactDownloadPublisher { redacted: true }")
    }
}

impl<Q, S, A, K> BrowserDownloadPublisher for ArtifactDownloadPublisher<Q, S, A, K>
where
    Q: ArtifactQuarantine + Clone,
    S: ArtifactScanner + Clone,
    A: ArtifactStore + Clone,
    K: Clock + Clone,
{
    fn publish(
        &self,
        authorization: &AuthorizationContext,
        root: &Path,
        file_name: &str,
        expected_sha256: &str,
        idempotency_key: &str,
        cancellation: &CancellationToken,
    ) -> Result<DownloadArtifact, ArtifactError> {
        let publisher = ArtifactPublisher::open(
            root,
            ArtifactScope::new(authorization.tenant(), authorization.workspace())?,
            self.policy_version.clone(),
            self.quarantine.clone(),
            self.scanner.clone(),
            self.artifacts.clone(),
            self.clock.clone(),
            self.audit.clone(),
        )?;
        let receipt = publisher.publish(
            authorization,
            &ArtifactPublishRequest::new(file_name, expected_sha256, idempotency_key)?,
            cancellation,
        )?;
        Ok(DownloadArtifact {
            artifact_id: receipt.artifact_id().to_owned(),
            size: receipt.size(),
            scanner: receipt.scanner().to_owned(),
            scanner_version: receipt.scanner_version().to_owned(),
            policy_version: receipt.policy_version().to_owned(),
            published_at_unix_ms: receipt.published_at_unix_ms(),
        })
    }
}

/// Broker download configuration: where, what, and through which publisher.
#[derive(Clone)]
pub struct BrowserDownloads {
    root: PathBuf,
    policy: DownloadPolicy,
    publisher: Arc<dyn BrowserDownloadPublisher>,
    max_bytes: u64,
}

impl BrowserDownloads {
    /// Configures downloads under an existing, absolute, canonical directory
    /// that must be broker-only: never a workspace or a profile.
    ///
    /// # Errors
    ///
    /// Rejects relative, missing, or symlinked roots, and size limits outside
    /// one byte through the artifact maximum.
    pub fn new(
        root: &Path,
        policy: DownloadPolicy,
        publisher: Arc<dyn BrowserDownloadPublisher>,
        max_bytes: u64,
    ) -> Result<Self, BrowserError> {
        let canonical = root.canonicalize().ok();
        let valid_root = root.is_absolute() && canonical.as_deref() == Some(root) && root.is_dir();
        if !valid_root || max_bytes == 0 || max_bytes > MAX_ARTIFACT_BYTES as u64 {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            root: root.to_path_buf(),
            policy,
            publisher,
            max_bytes,
        })
    }

    /// Creates the session's private download directory and its gate.
    pub(crate) fn open_session(
        &self,
        session_id: &str,
        tenant: &str,
        workspace: &str,
    ) -> Result<DownloadGate, BrowserError> {
        let directory = self.root.join(session_id);
        fs::DirBuilder::new()
            .mode(DIRECTORY_MODE)
            .create(&directory)
            .map_err(|_error| BrowserError::launch_failed())?;
        Ok(DownloadGate {
            origins: self.policy.origins_for(tenant, workspace),
            max_bytes: self.max_bytes,
            directory,
        })
    }

    pub(crate) fn publisher(&self) -> &dyn BrowserDownloadPublisher {
        self.publisher.as_ref()
    }
}

impl fmt::Debug for BrowserDownloads {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserDownloads { redacted: true }")
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Reads a completed download without following links: one regular file
/// with exactly one link, no larger than `max_bytes`.
pub(crate) fn read_download(directory: &Path, guid: &str, max_bytes: u64) -> Option<Vec<u8>> {
    if !valid_guid(guid) {
        return None;
    }
    let directory = rustix::fs::open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = openat(
        &directory,
        guid,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()?;
    let status = rustix::fs::fstat(&file).ok()?;
    let regular =
        rustix::fs::FileType::from_raw_mode(status.st_mode) == rustix::fs::FileType::RegularFile;
    let size = u64::try_from(status.st_size).ok()?;
    if !regular || status.st_nlink != 1 || size > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).ok()?);
    std::io::Read::read_to_end(
        &mut std::io::Read::take(fs::File::from(file), max_bytes + 1),
        &mut bytes,
    )
    .ok()?;
    (bytes.len() as u64 == size).then_some(bytes)
}

/// Removes a download's final and partial files; never follows links.
pub(crate) fn discard(directory: &Path, guid: &str) {
    if valid_guid(guid) {
        let _final = fs::remove_file(directory.join(guid));
        let _partial = fs::remove_file(directory.join(format!("{guid}.crdownload")));
    }
}

/// How a publication attempt ends for a download.
pub(crate) fn classify(error: &ArtifactError) -> DownloadState {
    match error.code() {
        ArtifactErrorCode::MalwareDetected => DownloadState::Quarantined {
            reason: "malware".to_owned(),
        },
        ArtifactErrorCode::ScannerUnavailable => DownloadState::Quarantined {
            reason: "scan_unavailable".to_owned(),
        },
        ArtifactErrorCode::QuarantineUnavailable
        | ArtifactErrorCode::StoreUnavailable
        | ArtifactErrorCode::AuditUnavailable
        | ArtifactErrorCode::ClockUnavailable
        | ArtifactErrorCode::Cancelled
        | ArtifactErrorCode::IdentityExpired => DownloadState::Quarantined {
            reason: "publish_unavailable".to_owned(),
        },
        _ => DownloadState::Blocked {
            reason: "invalid_file".to_owned(),
        },
    }
}

pub(crate) const fn block_reason(block: DownloadBlock) -> &'static str {
    match block {
        DownloadBlock::UnapprovedOrigin => "unapproved_origin",
        DownloadBlock::TooLarge => "too_large",
        DownloadBlock::Interrupted => "interrupted",
        DownloadBlock::LimitExceeded => "limit_exceeded",
    }
}

/// Whether a quarantined state should be retried on the next collection.
pub(crate) fn retryable(state: &DownloadState) -> bool {
    matches!(state, DownloadState::Quarantined { reason } if reason != "malware")
}
