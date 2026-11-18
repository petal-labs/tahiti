use std::{
    error::Error,
    fmt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::model::SessionOwner;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserAuditDecision {
    StartAuthorized,
    MetadataAuthorized,
    StopAuthorized,
    SnapshotAuthorized,
    ElementAuthorized,
    NavigateAuthorized,
    ClickAuthorized,
    TypeAuthorized,
    SelectAuthorized,
    AutofillAuthorized,
    ControlTaken,
    ControlRenewed,
    ControlReleased,
    ControlExpired,
    DownloadStarted,
    DownloadBlocked,
    DownloadQuarantined,
    DownloadPublished,
    Denied,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrowserAuditEvent {
    decision: BrowserAuditDecision,
    tenant: String,
    workspace: String,
    run: String,
    profile_id: String,
    at_unix_ms: u64,
    download_id: Option<String>,
    artifact_id: Option<String>,
}

impl BrowserAuditEvent {
    pub(crate) fn new(
        decision: BrowserAuditDecision,
        owner: &SessionOwner,
        profile_id: &str,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            tenant: owner.tenant().to_owned(),
            workspace: owner.workspace().to_owned(),
            run: owner.run().to_owned(),
            profile_id: profile_id.to_owned(),
            at_unix_ms,
            download_id: None,
            artifact_id: None,
        }
    }

    /// Correlates the event with a download and, once published, with the
    /// artifact audit's checksum-addressed `artifact_id`.
    #[must_use]
    pub(crate) fn with_download(mut self, download_id: &str, artifact_id: Option<&str>) -> Self {
        self.download_id = Some(download_id.to_owned());
        self.artifact_id = artifact_id.map(str::to_owned);
        self
    }

    #[must_use]
    pub fn download_id(&self) -> Option<&str> {
        self.download_id.as_deref()
    }

    #[must_use]
    pub fn artifact_id(&self) -> Option<&str> {
        self.artifact_id.as_deref()
    }

    #[must_use]
    pub const fn decision(&self) -> BrowserAuditDecision {
        self.decision
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }

    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for BrowserAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserAuditError;

impl fmt::Display for BrowserAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser audit storage failed")
    }
}

impl Error for BrowserAuditError {}

pub trait BrowserAuditSink: Send + Sync {
    /// Records an authorization decision before its browser side effect.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &BrowserAuditEvent) -> Result<(), BrowserAuditError>;
}

#[derive(Default)]
pub struct MemoryBrowserAuditSink {
    events: Mutex<Vec<BrowserAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryBrowserAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }

    /// Returns a stable copy of broker-owned audit evidence.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the buffer lock is unavailable.
    pub fn events(&self) -> Result<Vec<BrowserAuditEvent>, BrowserAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| BrowserAuditError)
    }
}

impl BrowserAuditSink for MemoryBrowserAuditSink {
    fn record(&self, event: &BrowserAuditEvent) -> Result<(), BrowserAuditError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(BrowserAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| BrowserAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryBrowserAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryBrowserAuditSink { redacted: true }")
    }
}
