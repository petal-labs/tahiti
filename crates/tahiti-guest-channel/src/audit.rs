use std::{
    error::Error,
    fmt,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};

use crate::ExecTermination;

const MAX_EVENT_BYTES: usize = 4_096;

/// Why the manager asked the guest to stop a command.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    Requested,
    LeaseEnded,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecAuditOutcome {
    Started,
    Exited,
    Signaled,
    TimedOut,
    OutputLimitExceeded,
    Cancelled,
    Rejected,
    Failed,
}

/// Redacted record of one exec lifecycle step. It never contains argv,
/// working directory, environment, or output content.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecAuditEvent {
    sandbox_id: String,
    lease_id: String,
    outcome: ExecAuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancel_reason: Option<CancelReason>,
    output_bytes: u64,
    recorded_at_unix_ms: u64,
}

impl ExecAuditEvent {
    pub(crate) fn started(sandbox_id: &str, lease_id: &str, recorded_at_unix_ms: u64) -> Self {
        Self {
            sandbox_id: sandbox_id.to_owned(),
            lease_id: lease_id.to_owned(),
            outcome: ExecAuditOutcome::Started,
            exit_code: None,
            signal: None,
            cancel_reason: None,
            output_bytes: 0,
            recorded_at_unix_ms,
        }
    }

    pub(crate) fn finished(
        &self,
        termination: ExecTermination,
        cancel_reason: Option<CancelReason>,
        output_bytes: u64,
        recorded_at_unix_ms: u64,
    ) -> Self {
        let (outcome, exit_code, signal) = match termination {
            ExecTermination::Exited { code } => (ExecAuditOutcome::Exited, Some(code), None),
            ExecTermination::Signaled { signal } => {
                (ExecAuditOutcome::Signaled, None, Some(signal))
            }
            ExecTermination::TimedOut => (ExecAuditOutcome::TimedOut, None, None),
            ExecTermination::OutputLimitExceeded => {
                (ExecAuditOutcome::OutputLimitExceeded, None, None)
            }
            ExecTermination::Cancelled => (ExecAuditOutcome::Cancelled, None, None),
        };
        Self {
            outcome,
            exit_code,
            signal,
            cancel_reason: (outcome == ExecAuditOutcome::Cancelled)
                .then_some(cancel_reason)
                .flatten(),
            output_bytes,
            recorded_at_unix_ms,
            ..self.clone()
        }
    }

    pub(crate) fn failed(
        &self,
        outcome: ExecAuditOutcome,
        output_bytes: u64,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            outcome,
            exit_code: None,
            signal: None,
            cancel_reason: None,
            output_bytes,
            recorded_at_unix_ms,
            ..self.clone()
        }
    }

    #[must_use]
    pub const fn outcome(&self) -> ExecAuditOutcome {
        self.outcome
    }

    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    #[must_use]
    pub const fn signal(&self) -> Option<i32> {
        self.signal
    }

    #[must_use]
    pub const fn cancel_reason(&self) -> Option<CancelReason> {
        self.cancel_reason
    }

    #[must_use]
    pub const fn output_bytes(&self) -> u64 {
        self.output_bytes
    }

    #[must_use]
    pub const fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }
}

impl fmt::Debug for ExecAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecAuditEvent")
            .field("outcome", &self.outcome)
            .field("cancel_reason", &self.cancel_reason)
            .field("output_bytes", &self.output_bytes)
            .field("identifiers", &"redacted")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecAuditError;

impl fmt::Display for ExecAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("exec audit storage failed")
    }
}

impl Error for ExecAuditError {}

pub trait ExecAuditSink: Send + Sync {
    /// Persists one exec audit event.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &ExecAuditEvent) -> Result<(), ExecAuditError>;
}

#[derive(Default)]
pub struct MemoryExecAuditSink {
    events: Mutex<Vec<ExecAuditEvent>>,
}

impl MemoryExecAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns recorded events in order; empty if the lock was poisoned.
    #[must_use]
    pub fn events(&self) -> Vec<ExecAuditEvent> {
        self.events
            .lock()
            .map_or_else(|_poisoned| Vec::new(), |events| events.clone())
    }
}

impl ExecAuditSink for MemoryExecAuditSink {
    fn record(&self, event: &ExecAuditEvent) -> Result<(), ExecAuditError> {
        self.events
            .lock()
            .map_err(|_error| ExecAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryExecAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryExecAuditSink")
    }
}

/// Append-only JSONL sink that flushes each event to an owner-only file.
pub struct FileExecAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl FileExecAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            write_lock: Mutex::new(()),
        }
    }
}

impl ExecAuditSink for FileExecAuditSink {
    fn record(&self, event: &ExecAuditEvent) -> Result<(), ExecAuditError> {
        let mut encoded = serde_json::to_vec(event).map_err(|_error| ExecAuditError)?;
        if encoded.len() > MAX_EVENT_BYTES {
            return Err(ExecAuditError);
        }
        encoded.push(b'\n');
        let _guard = self.write_lock.lock().map_err(|_error| ExecAuditError)?;
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path).map_err(|_error| ExecAuditError)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_error| ExecAuditError)?;
        }
        file.write_all(&encoded).map_err(|_error| ExecAuditError)?;
        file.sync_all().map_err(|_error| ExecAuditError)
    }
}

impl fmt::Debug for FileExecAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileExecAuditSink { path: redacted }")
    }
}
