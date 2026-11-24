use std::{
    error::Error,
    fmt,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupReason {
    LeaseExpired,
    LeaseReleased,
    PauseRequested,
    /// An operator finished a cleanup that exhausted its retries (#145).
    OperatorRequested,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupOutcome {
    Started,
    Reaped,
    AlreadyAbsent,
    Failed,
    /// The resource still runs under a UID the operator did not confirm;
    /// nothing was reaped.
    Refused,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleAuditEvent {
    sandbox_id: String,
    lease_id: String,
    reason: CleanupReason,
    outcome: CleanupOutcome,
    attempt: u8,
    recorded_at_unix_ms: u64,
}

impl LifecycleAuditEvent {
    pub(crate) fn new(
        sandbox_id: String,
        lease_id: String,
        reason: CleanupReason,
        outcome: CleanupOutcome,
        attempt: u8,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            sandbox_id,
            lease_id,
            reason,
            outcome,
            attempt,
            recorded_at_unix_ms,
        }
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
    pub const fn reason(&self) -> CleanupReason {
        self.reason
    }
    #[must_use]
    pub const fn outcome(&self) -> CleanupOutcome {
        self.outcome
    }
    #[must_use]
    pub const fn attempt(&self) -> u8 {
        self.attempt
    }
    #[must_use]
    pub const fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }
}

impl fmt::Debug for LifecycleAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LifecycleAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditSinkError;

impl AuditSinkError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for AuditSinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("lifecycle audit storage failed")
    }
}

impl Error for AuditSinkError {}

pub trait LifecycleAuditSink: Send + Sync {
    /// Persists one correlated lifecycle audit event.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError>;
}

#[derive(Default)]
pub struct MemoryLifecycleAuditSink {
    events: Mutex<Vec<LifecycleAuditEvent>>,
}

impl MemoryLifecycleAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a stable snapshot of recorded events.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<LifecycleAuditEvent>, AuditSinkError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| AuditSinkError)
    }
}

impl LifecycleAuditSink for MemoryLifecycleAuditSink {
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        self.events
            .lock()
            .map_err(|_error| AuditSinkError)?
            .push(event.clone());
        Ok(())
    }
}

pub struct FileLifecycleAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl FileLifecycleAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            write_lock: Mutex::new(()),
        }
    }
}

impl LifecycleAuditSink for FileLifecycleAuditSink {
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        let mut encoded = serde_json::to_vec(event).map_err(|_error| AuditSinkError)?;
        if encoded.len() > 4_096 {
            return Err(AuditSinkError);
        }
        encoded.push(b'\n');
        let _guard = self.write_lock.lock().map_err(|_error| AuditSinkError)?;
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path).map_err(|_error| AuditSinkError)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_error| AuditSinkError)?;
        }
        file.write_all(&encoded).map_err(|_error| AuditSinkError)?;
        file.sync_all().map_err(|_error| AuditSinkError)
    }
}

impl fmt::Debug for FileLifecycleAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileLifecycleAuditSink { path: redacted }")
    }
}
