use std::{
    error::Error,
    fmt,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};

use tahiti_telemetry::{Pseudonymizer, ReferenceKind};

use crate::{ExecTermination, GuestChannelErrorCode};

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
        append_event(&self.path, &self.write_lock, event).ok_or(ExecAuditError)
    }
}

/// Appends one event as a JSON line to an owner-only file and syncs it.
/// `None` on any failure, including an event over [`MAX_EVENT_BYTES`].
fn append_event(path: &Path, write_lock: &Mutex<()>, event: &impl Serialize) -> Option<()> {
    let mut encoded = serde_json::to_vec(event).ok()?;
    if encoded.len() > MAX_EVENT_BYTES {
        return None;
    }
    encoded.push(b'\n');
    let _guard = write_lock.lock().ok()?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .ok()?;
    }
    file.write_all(&encoded).ok()?;
    file.sync_all().ok()
}

impl fmt::Debug for FileExecAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileExecAuditSink { path: redacted }")
    }
}

/// The file operation an audit record describes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAuditOperation {
    Write,
    Mkdir,
}

/// One step of a file operation: `Started` before the guest is contacted,
/// then exactly one terminal outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAuditOutcome {
    Started,
    /// The write was published and confirmed durable.
    Written,
    /// The directory was created.
    Created,
    /// `mkdir` with `parents` found the directory already present.
    AlreadyPresent,
    /// The guest refused the path, the target, the content, or the space.
    Rejected,
    /// The content may be visible but is not confirmed durable.
    Unconfirmed,
    /// The operation failed before any effect could be confirmed.
    Failed,
}

/// Redacted record of one file operation step. It never contains the path,
/// only a keyed reference to it scoped by the workspace binding, and never
/// the content, only its declared size and SHA-256.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileAuditEvent {
    sandbox_id: String,
    lease_id: String,
    operation: FileAuditOperation,
    outcome: FileAuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_code: Option<GuestChannelErrorCode>,
    path_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overwrite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parents: Option<bool>,
    recorded_at_unix_ms: u64,
}

impl FileAuditEvent {
    pub(crate) fn write_started(
        target: (&str, &str),
        path_ref: String,
        request: &tahiti_protocol::FileWriteRequest,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            sandbox_id: target.0.to_owned(),
            lease_id: target.1.to_owned(),
            operation: FileAuditOperation::Write,
            outcome: FileAuditOutcome::Started,
            error_code: None,
            path_ref,
            size: Some(request.size),
            sha256: Some(request.sha256.clone()),
            overwrite: Some(request.overwrite),
            parents: None,
            recorded_at_unix_ms,
        }
    }

    pub(crate) fn mkdir_started(
        target: (&str, &str),
        path_ref: String,
        request: &tahiti_protocol::DirectoryCreateRequest,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            sandbox_id: target.0.to_owned(),
            lease_id: target.1.to_owned(),
            operation: FileAuditOperation::Mkdir,
            outcome: FileAuditOutcome::Started,
            error_code: None,
            path_ref,
            size: None,
            sha256: None,
            overwrite: None,
            parents: Some(request.parents),
            recorded_at_unix_ms,
        }
    }

    /// The terminal record that follows this `Started` record.
    pub(crate) fn finished(
        &self,
        outcome: FileAuditOutcome,
        error_code: Option<GuestChannelErrorCode>,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            outcome,
            error_code,
            recorded_at_unix_ms,
            ..self.clone()
        }
    }

    #[must_use]
    pub const fn operation(&self) -> FileAuditOperation {
        self.operation
    }

    #[must_use]
    pub const fn outcome(&self) -> FileAuditOutcome {
        self.outcome
    }

    #[must_use]
    pub const fn error_code(&self) -> Option<GuestChannelErrorCode> {
        self.error_code
    }

    #[must_use]
    pub fn path_ref(&self) -> &str {
        &self.path_ref
    }

    #[must_use]
    pub const fn size(&self) -> Option<u64> {
        self.size
    }

    #[must_use]
    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }

    #[must_use]
    pub const fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }
}

impl fmt::Debug for FileAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileAuditEvent")
            .field("operation", &self.operation)
            .field("outcome", &self.outcome)
            .field("error_code", &self.error_code)
            .field("size", &self.size)
            .field("identifiers", &"redacted")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileAuditError;

impl fmt::Display for FileAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("file audit storage failed")
    }
}

impl Error for FileAuditError {}

pub trait FileAuditSink: Send + Sync {
    /// Persists one file operation audit event.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &FileAuditEvent) -> Result<(), FileAuditError>;
}

/// Where a file operation is audited, and how its path is referenced.
pub struct FileAudit<'a> {
    pub sink: &'a dyn FileAuditSink,
    /// Keys the path reference (ADR-043).
    pub references: &'a Pseudonymizer,
    /// Scopes the path reference, so equal paths in two workspaces never
    /// correlate. The same binding artifact references use.
    pub workspace_binding: &'a str,
}

impl FileAudit<'_> {
    pub(crate) fn path_ref(&self, path: &str) -> String {
        self.references
            .reference(ReferenceKind::Path, self.workspace_binding, path)
    }
}

impl fmt::Debug for FileAudit<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileAudit { redacted: true }")
    }
}

#[derive(Default)]
pub struct MemoryFileAuditSink {
    events: Mutex<Vec<FileAuditEvent>>,
}

impl MemoryFileAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns recorded events in order; empty if the lock was poisoned.
    #[must_use]
    pub fn events(&self) -> Vec<FileAuditEvent> {
        self.events
            .lock()
            .map_or_else(|_poisoned| Vec::new(), |events| events.clone())
    }
}

impl FileAuditSink for MemoryFileAuditSink {
    fn record(&self, event: &FileAuditEvent) -> Result<(), FileAuditError> {
        self.events
            .lock()
            .map_err(|_error| FileAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryFileAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryFileAuditSink")
    }
}

/// Append-only JSONL sink that flushes each file audit event to an
/// owner-only file.
pub struct JsonlFileAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlFileAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            write_lock: Mutex::new(()),
        }
    }
}

impl FileAuditSink for JsonlFileAuditSink {
    fn record(&self, event: &FileAuditEvent) -> Result<(), FileAuditError> {
        append_event(&self.path, &self.write_lock, event).ok_or(FileAuditError)
    }
}

impl fmt::Debug for JsonlFileAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JsonlFileAuditSink { path: redacted }")
    }
}
