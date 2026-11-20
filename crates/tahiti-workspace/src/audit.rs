use std::{
    error::Error,
    fmt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeAuditDecision {
    ClaimAuthorized,
    AttachAuthorized,
    DetachAuthorized,
    SnapshotCreated,
    RestoreAuthorized,
    Denied,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct VolumeAuditEvent {
    decision: VolumeAuditDecision,
    tenant: String,
    workspace: String,
    volume_id: String,
    compute_id: Option<String>,
    at_unix_ms: u64,
}

impl VolumeAuditEvent {
    pub(crate) fn new(
        decision: VolumeAuditDecision,
        tenant: &str,
        workspace: &str,
        volume_id: &str,
        compute_id: Option<&str>,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            volume_id: volume_id.to_owned(),
            compute_id: compute_id.map(str::to_owned),
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> VolumeAuditDecision {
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
    pub fn volume_id(&self) -> &str {
        &self.volume_id
    }

    #[must_use]
    pub fn compute_id(&self) -> Option<&str> {
        self.compute_id.as_deref()
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for VolumeAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VolumeAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeAuditError;

impl fmt::Display for VolumeAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("workspace volume audit storage failed")
    }
}

impl Error for VolumeAuditError {}

pub trait VolumeAuditSink: Send + Sync {
    /// Records an authorization decision before its storage mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &VolumeAuditEvent) -> Result<(), VolumeAuditError>;
}

#[derive(Default)]
pub struct MemoryVolumeAuditSink {
    events: Mutex<Vec<VolumeAuditEvent>>,
    failing: AtomicBool,
}

impl MemoryVolumeAuditSink {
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

    /// Returns a stable copy of manager-owned audit evidence.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the buffer lock is unavailable.
    pub fn events(&self) -> Result<Vec<VolumeAuditEvent>, VolumeAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| VolumeAuditError)
    }
}

impl VolumeAuditSink for MemoryVolumeAuditSink {
    fn record(&self, event: &VolumeAuditEvent) -> Result<(), VolumeAuditError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(VolumeAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| VolumeAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryVolumeAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryVolumeAuditSink { redacted: true }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The external audit record schema (ADR-049).
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = VolumeAuditEvent::new(
            VolumeAuditDecision::AttachAuthorized,
            "tenant-a",
            "workspace-a",
            "vol-a",
            Some("compute-a"),
            7,
        );
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "attach_authorized",
                "tenant": "tenant-a",
                "workspace": "workspace-a",
                "volume_id": "vol-a",
                "compute_id": "compute-a",
                "at_unix_ms": 7
            })
        );
    }
}
