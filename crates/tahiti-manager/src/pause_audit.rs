use std::{
    error::Error,
    fmt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseResumeAuditDecision {
    PauseAuthorized,
    ResumeAuthorized,
}

#[derive(Clone, Eq, PartialEq)]
pub struct PauseResumeAuditEvent {
    decision: PauseResumeAuditDecision,
    tenant: String,
    workspace: String,
    sandbox_id: String,
    lease_id: String,
    recorded_at_unix_ms: u64,
}

impl PauseResumeAuditEvent {
    pub(crate) fn new(
        decision: PauseResumeAuditDecision,
        tenant: &str,
        workspace: &str,
        sandbox_id: &str,
        lease_id: &str,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            lease_id: lease_id.to_owned(),
            recorded_at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> PauseResumeAuditDecision {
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
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub const fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }
}

impl fmt::Debug for PauseResumeAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PauseResumeAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PauseResumeAuditError;

impl fmt::Display for PauseResumeAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("pause/resume audit storage failed")
    }
}

impl Error for PauseResumeAuditError {}

pub trait PauseResumeAuditSink: Send + Sync {
    /// Records an authorization decision before manager state mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when audit storage is unavailable.
    fn record(&self, event: &PauseResumeAuditEvent) -> Result<(), PauseResumeAuditError>;
}

#[derive(Default)]
pub struct MemoryPauseResumeAuditSink {
    events: Mutex<Vec<PauseResumeAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryPauseResumeAuditSink {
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

    /// Returns a stable copy of recorded events.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<PauseResumeAuditEvent>, PauseResumeAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| PauseResumeAuditError)
    }
}

impl PauseResumeAuditSink for MemoryPauseResumeAuditSink {
    fn record(&self, event: &PauseResumeAuditEvent) -> Result<(), PauseResumeAuditError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(PauseResumeAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| PauseResumeAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryPauseResumeAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryPauseResumeAuditSink { redacted: true }")
    }
}
