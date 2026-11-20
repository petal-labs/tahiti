use std::{error::Error, fmt, sync::Mutex};

use tahiti_auth::AuthorizationContext;

use crate::MemoryRequest;

/// The schema version of [`MemoryAuditEvent`].
pub const MEMORY_AUDIT_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAuditDecision {
    Allowed,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryDenialReason {
    ExpiredIdentity,
    InactiveLease,
    LeaseUnavailable,
    NoBinding,
    ReadOnly,
}

/// One memory authorization decision, recorded outside the guest before the
/// decision takes effect. It names the trusted subject, the operation, the
/// mapping revision that decided, and, for an allow, the namespace. It never
/// holds a key, value, cursor, or credential.
#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct MemoryAuditEvent {
    decision: MemoryAuditDecision,
    denial_reason: Option<MemoryDenialReason>,
    request_id: String,
    tenant: String,
    workspace: String,
    run: String,
    lease_id: String,
    sandbox_id: String,
    operation: &'static str,
    namespace: Option<String>,
    mapping_revision: u64,
    at_unix_ms: u64,
}

impl MemoryAuditEvent {
    pub(crate) fn allowed(
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        namespace: &str,
        mapping_revision: u64,
        at_unix_ms: u64,
    ) -> Self {
        let mut event = Self::new(
            MemoryAuditDecision::Allowed,
            None,
            authorization,
            request,
            mapping_revision,
            at_unix_ms,
        );
        event.namespace = Some(namespace.to_owned());
        event
    }

    pub(crate) fn denied(
        reason: MemoryDenialReason,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        mapping_revision: u64,
        at_unix_ms: u64,
    ) -> Self {
        Self::new(
            MemoryAuditDecision::Denied,
            Some(reason),
            authorization,
            request,
            mapping_revision,
            at_unix_ms,
        )
    }

    fn new(
        decision: MemoryAuditDecision,
        denial_reason: Option<MemoryDenialReason>,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        mapping_revision: u64,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            denial_reason,
            request_id: request.request_id().to_owned(),
            tenant: authorization.tenant().to_owned(),
            workspace: authorization.workspace().to_owned(),
            run: authorization.run().to_owned(),
            lease_id: request.target().lease_id().to_owned(),
            sandbox_id: request.target().sandbox_id().to_owned(),
            operation: request.operation().name(),
            namespace: None,
            mapping_revision,
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn version(&self) -> u16 {
        MEMORY_AUDIT_VERSION
    }

    #[must_use]
    pub const fn decision(&self) -> MemoryAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn denial_reason(&self) -> Option<MemoryDenialReason> {
        self.denial_reason
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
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
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    #[must_use]
    pub const fn operation(&self) -> &'static str {
        self.operation
    }

    /// Returns the authorized namespace; a denial names none.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// Returns the revision of the namespace mapping in force for the decision.
    #[must_use]
    pub const fn mapping_revision(&self) -> u64 {
        self.mapping_revision
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for MemoryAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryAuditError;

impl MemoryAuditError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for MemoryAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("memory audit storage failed")
    }
}

impl Error for MemoryAuditError {}

pub trait MemoryAuditSink: Send + Sync {
    /// Records one memory authorization decision outside the guest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable audit storage is unavailable.
    fn record(&self, event: &MemoryAuditEvent) -> Result<(), MemoryAuditError>;
}

#[derive(Default)]
pub struct InMemoryAuditSink {
    events: Mutex<Vec<MemoryAuditEvent>>,
}

impl InMemoryAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a stable copy of recorded decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<MemoryAuditEvent>, MemoryAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| MemoryAuditError)
    }
}

impl MemoryAuditSink for InMemoryAuditSink {
    fn record(&self, event: &MemoryAuditEvent) -> Result<(), MemoryAuditError> {
        self.events
            .lock()
            .map_err(|_error| MemoryAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for InMemoryAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryAuditSink { redacted: true }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The external audit record schema (ADR-049). It never holds a key,
    /// value, cursor, or credential.
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = MemoryAuditEvent {
            decision: MemoryAuditDecision::Allowed,
            denial_reason: None,
            request_id: "req-1".to_owned(),
            tenant: "tenant-a".to_owned(),
            workspace: "workspace-a".to_owned(),
            run: "run-a".to_owned(),
            lease_id: "lease-a".to_owned(),
            sandbox_id: "sandbox-a".to_owned(),
            operation: "get",
            namespace: Some("ns-a".to_owned()),
            mapping_revision: 3,
            at_unix_ms: 7,
        };
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "allowed",
                "denial_reason": null,
                "request_id": "req-1",
                "tenant": "tenant-a",
                "workspace": "workspace-a",
                "run": "run-a",
                "lease_id": "lease-a",
                "sandbox_id": "sandbox-a",
                "operation": "get",
                "namespace": "ns-a",
                "mapping_revision": 3,
                "at_unix_ms": 7
            })
        );
    }
}
