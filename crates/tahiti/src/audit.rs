//! Append-only audit for the service.
//!
//! Every authenticated operation is recorded before it has any effect. A
//! request whose event cannot be recorded is refused. Events carry
//! identifiers only: never a path, argv, file content, or credential.

use std::{
    fmt,
    fs::OpenOptions,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::Serialize;
use tahiti_auth::AuthorizationContext;
use tahiti_driver_k8s::{RuntimeAuditError, RuntimeAuditEvent, RuntimeAuditSink};

pub const CONTROL_AUDIT_VERSION: u16 = 1;
const MAX_EVENT_BYTES: usize = 4_096;

/// The protocol operation an event records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlOperation {
    CreateSandbox,
    ReleaseSandbox,
    GetLease,
    RenewLease,
    ExecSandbox,
    ReadFile,
    ListFiles,
    WriteFile,
    CreateDirectory,
}

/// One authenticated request, recorded before any effect.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct ControlAuditEvent {
    version: u16,
    operation: ControlOperation,
    tenant: String,
    workspace: String,
    run: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_id: Option<String>,
    recorded_at_unix_ms: u64,
}

impl ControlAuditEvent {
    pub(crate) fn new(
        operation: ControlOperation,
        authorization: &AuthorizationContext,
        sandbox_id: Option<&str>,
        lease_id: Option<&str>,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            version: CONTROL_AUDIT_VERSION,
            operation,
            tenant: authorization.tenant().to_owned(),
            workspace: authorization.workspace().to_owned(),
            run: authorization.run().to_owned(),
            sandbox_id: sandbox_id.map(str::to_owned),
            lease_id: lease_id.map(str::to_owned),
            recorded_at_unix_ms,
        }
    }

    #[must_use]
    pub const fn operation(&self) -> ControlOperation {
        self.operation
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn sandbox_id(&self) -> Option<&str> {
        self.sandbox_id.as_deref()
    }

    #[must_use]
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.as_deref()
    }
}

impl fmt::Debug for ControlAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ControlAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlAuditError;

impl fmt::Display for ControlAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("control audit storage failed")
    }
}

impl std::error::Error for ControlAuditError {}

pub trait ControlAuditSink: Send + Sync {
    /// Durably records one event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlAuditError`] when the event is not durable.
    fn record(&self, event: &ControlAuditEvent) -> Result<(), ControlAuditError>;
}

/// An in-memory sink that can be made to fail, for tests and embedding.
#[derive(Default)]
pub struct MemoryControlAuditSink {
    events: Mutex<Vec<ControlAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryControlAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every later record fail, to simulate an audit outage.
    pub fn fail(&self) {
        self.failing.store(true, Ordering::SeqCst);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::SeqCst);
    }

    /// # Errors
    ///
    /// Returns [`ControlAuditError`] when the buffer is unavailable.
    pub fn events(&self) -> Result<Vec<ControlAuditEvent>, ControlAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| ControlAuditError)
    }
}

impl ControlAuditSink for MemoryControlAuditSink {
    fn record(&self, event: &ControlAuditEvent) -> Result<(), ControlAuditError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(ControlAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| ControlAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryControlAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryControlAuditSink { redacted: true }")
    }
}

/// Append-only, owner-only JSONL control audit, synced on every event.
pub struct FileControlAuditSink {
    file: AppendFile,
}

impl FileControlAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            file: AppendFile::new(path),
        }
    }
}

impl ControlAuditSink for FileControlAuditSink {
    fn record(&self, event: &ControlAuditEvent) -> Result<(), ControlAuditError> {
        let encoded = serde_json::to_vec(event).map_err(|_error| ControlAuditError)?;
        self.file.append(encoded).map_err(|()| ControlAuditError)
    }
}

impl fmt::Debug for FileControlAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileControlAuditSink { path: redacted }")
    }
}

pub const OPERATOR_AUDIT_VERSION: u16 = 1;

/// The operator command an event records (#145).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorOperation {
    ClearExhaustedSandbox,
    RetireVolume,
    RecoverVolume,
    ConfirmVolumeDestroyed,
    DeleteBrowserProfile,
    ConfirmBrowserProfileDestroyed,
}

/// One authorized operator command, recorded before it acts. It names the
/// operator, and the resource by tenant and workspace, the sandbox and
/// lease for a sandbox command, and the UID the operator confirmed: a
/// volume's claim UID, or a browser profile's ID.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct OperatorAuditEvent {
    version: u16,
    operation: OperatorOperation,
    principal: String,
    tenant: String,
    workspace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_uid: Option<String>,
    recorded_at_unix_ms: u64,
}

impl OperatorAuditEvent {
    pub(crate) fn clear_exhausted(
        principal: &str,
        request: &tahiti_manager::ExhaustedCleanup,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            version: OPERATOR_AUDIT_VERSION,
            operation: OperatorOperation::ClearExhaustedSandbox,
            principal: principal.to_owned(),
            tenant: request.tenant().to_owned(),
            workspace: request.workspace().to_owned(),
            sandbox_id: Some(request.sandbox_id().to_owned()),
            lease_id: Some(request.lease_id().to_owned()),
            resource_uid: request.resource_uid().map(str::to_owned),
            recorded_at_unix_ms,
        }
    }

    pub(crate) fn volume(
        operation: OperatorOperation,
        principal: &str,
        request: &crate::operator::VolumeLifecycleRequest,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            version: OPERATOR_AUDIT_VERSION,
            operation,
            principal: principal.to_owned(),
            tenant: request.tenant.clone(),
            workspace: request.workspace.clone(),
            sandbox_id: None,
            lease_id: None,
            resource_uid: Some(request.resource_uid.clone()),
            recorded_at_unix_ms,
        }
    }

    pub(crate) fn browser_profile(
        operation: OperatorOperation,
        principal: &str,
        request: &crate::operator::BrowserProfileRequest,
        recorded_at_unix_ms: u64,
    ) -> Self {
        Self {
            version: OPERATOR_AUDIT_VERSION,
            operation,
            principal: principal.to_owned(),
            tenant: request.tenant.clone(),
            workspace: request.workspace.clone(),
            sandbox_id: None,
            lease_id: None,
            resource_uid: Some(request.profile_id.clone()),
            recorded_at_unix_ms,
        }
    }

    #[must_use]
    pub const fn operation(&self) -> OperatorOperation {
        self.operation
    }

    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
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
    pub fn sandbox_id(&self) -> Option<&str> {
        self.sandbox_id.as_deref()
    }

    #[must_use]
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.as_deref()
    }

    #[must_use]
    pub fn resource_uid(&self) -> Option<&str> {
        self.resource_uid.as_deref()
    }
}

impl fmt::Debug for OperatorAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OperatorAuditEvent { redacted: true }")
    }
}

pub trait OperatorAuditSink: Send + Sync {
    /// Durably records one event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlAuditError`] when the event is not durable.
    fn record(&self, event: &OperatorAuditEvent) -> Result<(), ControlAuditError>;
}

/// An in-memory operator sink that can be made to fail, for tests.
#[derive(Default)]
pub struct MemoryOperatorAuditSink {
    events: Mutex<Vec<OperatorAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryOperatorAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every later record fail, to simulate an audit outage.
    pub fn fail(&self) {
        self.failing.store(true, Ordering::SeqCst);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::SeqCst);
    }

    /// # Errors
    ///
    /// Returns [`ControlAuditError`] when the buffer is unavailable.
    pub fn events(&self) -> Result<Vec<OperatorAuditEvent>, ControlAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| ControlAuditError)
    }
}

impl OperatorAuditSink for MemoryOperatorAuditSink {
    fn record(&self, event: &OperatorAuditEvent) -> Result<(), ControlAuditError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(ControlAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| ControlAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryOperatorAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryOperatorAuditSink { redacted: true }")
    }
}

/// Append-only, owner-only JSONL operator audit, synced on every event.
pub struct FileOperatorAuditSink {
    file: AppendFile,
}

impl FileOperatorAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            file: AppendFile::new(path),
        }
    }
}

impl OperatorAuditSink for FileOperatorAuditSink {
    fn record(&self, event: &OperatorAuditEvent) -> Result<(), ControlAuditError> {
        let encoded = serde_json::to_vec(event).map_err(|_error| ControlAuditError)?;
        self.file.append(encoded).map_err(|()| ControlAuditError)
    }
}

impl fmt::Debug for FileOperatorAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileOperatorAuditSink { path: redacted }")
    }
}

/// Append-only, owner-only JSONL record of every runtime decision the
/// Kubernetes driver makes before a create (ADR-005).
pub struct FileRuntimeAuditSink {
    file: AppendFile,
}

impl FileRuntimeAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            file: AppendFile::new(path),
        }
    }
}

#[derive(Serialize)]
struct RuntimeRecord<'a> {
    version: u16,
    decision: &'static str,
    refusal: Option<&'static str>,
    runtime_class: &'static str,
    expected_handler: &'static str,
    observed_handler: Option<&'a str>,
    isolation: &'static str,
    production: bool,
    resource_name: &'a str,
}

impl RuntimeAuditSink for FileRuntimeAuditSink {
    fn record(&self, event: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError> {
        let record = RuntimeRecord {
            version: event.version(),
            decision: match event.decision() {
                tahiti_driver_k8s::RuntimeAuditDecision::Admitted => "admitted",
                tahiti_driver_k8s::RuntimeAuditDecision::Refused => "refused",
            },
            refusal: event.refusal().map(|refusal| match refusal {
                tahiti_driver_k8s::RuntimeRefusal::Missing => "missing",
                tahiti_driver_k8s::RuntimeRefusal::HandlerMismatch => "handler_mismatch",
                tahiti_driver_k8s::RuntimeRefusal::Unverified => "unverified",
            }),
            runtime_class: event.runtime_class(),
            expected_handler: event.expected_handler(),
            observed_handler: event.observed_handler(),
            isolation: event.isolation(),
            production: event.production(),
            resource_name: event.resource_name(),
        };
        let encoded = serde_json::to_vec(&record).map_err(|_error| RuntimeAuditError)?;
        self.file.append(encoded).map_err(|()| RuntimeAuditError)
    }
}

impl fmt::Debug for FileRuntimeAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileRuntimeAuditSink { path: redacted }")
    }
}

/// Proves an audit file can be opened for owner-only appending, without
/// writing to it. The service refuses to start when any stream cannot.
///
/// # Errors
///
/// Returns `Err(())` when the file cannot be created or opened for append.
pub(crate) fn probe(path: &Path) -> Result<(), ()> {
    open_append(path).map(drop)
}

struct AppendFile {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl AppendFile {
    fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            write_lock: Mutex::new(()),
        }
    }

    fn append(&self, mut encoded: Vec<u8>) -> Result<(), ()> {
        if encoded.len() > MAX_EVENT_BYTES {
            return Err(());
        }
        encoded.push(b'\n');
        let _guard = self.write_lock.lock().map_err(|_error| ())?;
        let mut file = open_append(&self.path)?;
        file.write_all(&encoded).map_err(|_error| ())?;
        file.sync_all().map_err(|_error| ())
    }
}

fn open_append(path: &Path) -> Result<std::fs::File, ()> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|_error| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_error| ())?;
    }
    Ok(file)
}
