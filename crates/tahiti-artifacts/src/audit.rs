use std::{
    error::Error,
    fmt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactAuditDecision {
    PublishAuthorized,
    Denied,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ArtifactAuditEvent {
    decision: ArtifactAuditDecision,
    workspace_binding: String,
    artifact_id: String,
    receipt_id: String,
    at_unix_ms: u64,
}

impl ArtifactAuditEvent {
    pub(crate) fn new(
        decision: ArtifactAuditDecision,
        workspace_binding: String,
        artifact_id: &str,
        receipt_id: &str,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            workspace_binding,
            artifact_id: artifact_id.to_owned(),
            receipt_id: receipt_id.to_owned(),
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> ArtifactAuditDecision {
        self.decision
    }

    #[must_use]
    pub fn workspace_binding(&self) -> &str {
        &self.workspace_binding
    }

    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub fn receipt_id(&self) -> &str {
        &self.receipt_id
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for ArtifactAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactAuditError;

impl fmt::Display for ArtifactAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("artifact audit storage failed")
    }
}

impl Error for ArtifactAuditError {}

pub trait ArtifactAuditSink: Send + Sync {
    /// Records a redacted decision before immutable publication.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &ArtifactAuditEvent) -> Result<(), ArtifactAuditError>;
}

#[derive(Default)]
pub struct MemoryArtifactAuditSink {
    events: Mutex<Vec<ArtifactAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryArtifactAuditSink {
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

    /// Returns stable test evidence.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the evidence lock is unavailable.
    pub fn events(&self) -> Result<Vec<ArtifactAuditEvent>, ArtifactAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| ArtifactAuditError)
    }
}

impl ArtifactAuditSink for MemoryArtifactAuditSink {
    fn record(&self, event: &ArtifactAuditEvent) -> Result<(), ArtifactAuditError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ArtifactAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| ArtifactAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryArtifactAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryArtifactAuditSink { redacted: true }")
    }
}
