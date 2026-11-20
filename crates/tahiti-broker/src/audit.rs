use std::{error::Error, fmt, sync::Mutex};

use crate::{BrokerActionRequest, BrokerSubject};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerAuditDecision {
    Allowed,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerDenialReason {
    ExpiredIdentity,
    InactiveLease,
    LeaseUnavailable,
    CredentialUnavailable,
    ConnectorMismatch,
    PolicyUnavailable,
    Scope,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct BrokerAuditEvent {
    decision: BrokerAuditDecision,
    denial_reason: Option<BrokerDenialReason>,
    request_id: String,
    subject: BrokerSubject,
    connector: String,
    action: String,
    at_unix_ms: u64,
}

impl BrokerAuditEvent {
    pub(crate) fn allowed(
        subject: BrokerSubject,
        request: &BrokerActionRequest,
        at_unix_ms: u64,
    ) -> Self {
        Self::new(
            BrokerAuditDecision::Allowed,
            None,
            subject,
            request,
            at_unix_ms,
        )
    }

    pub(crate) fn denied(
        reason: BrokerDenialReason,
        subject: BrokerSubject,
        request: &BrokerActionRequest,
        at_unix_ms: u64,
    ) -> Self {
        Self::new(
            BrokerAuditDecision::Denied,
            Some(reason),
            subject,
            request,
            at_unix_ms,
        )
    }

    fn new(
        decision: BrokerAuditDecision,
        denial_reason: Option<BrokerDenialReason>,
        subject: BrokerSubject,
        request: &BrokerActionRequest,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            denial_reason,
            request_id: request.request_id().to_owned(),
            subject,
            connector: request.scope().connector().to_owned(),
            action: request.scope().action().to_owned(),
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> BrokerAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn denial_reason(&self) -> Option<BrokerDenialReason> {
        self.denial_reason
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    #[must_use]
    pub const fn subject(&self) -> &BrokerSubject {
        &self.subject
    }

    #[must_use]
    pub fn connector(&self) -> &str {
        &self.connector
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for BrokerAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditError;

impl AuditError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("broker audit storage failed")
    }
}

impl Error for AuditError {}

pub trait BrokerAuditSink: Send + Sync {
    /// Records one broker authorization decision outside the guest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable audit storage is unavailable.
    fn record(&self, event: &BrokerAuditEvent) -> Result<(), AuditError>;
}

#[derive(Default)]
pub struct MemoryBrokerAuditSink {
    events: Mutex<Vec<BrokerAuditEvent>>,
}

impl MemoryBrokerAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a stable copy of recorded decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<BrokerAuditEvent>, AuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| AuditError)
    }
}

impl BrokerAuditSink for MemoryBrokerAuditSink {
    fn record(&self, event: &BrokerAuditEvent) -> Result<(), AuditError> {
        self.events
            .lock()
            .map_err(|_error| AuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryBrokerAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryBrokerAuditSink { redacted: true }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject() -> BrokerSubject {
        let authorization = tahiti_auth::IdentityBinding::new(
            "spiffe://tahiti.test/a",
            "tenant-a",
            "workspace-a",
            "run-a",
        )
        .expect("identity")
        .bind_verified_credential(u64::MAX)
        .expect("credential");
        let target = tahiti_manager::LeaseTarget::new("lease-a", "sandbox-a").expect("target");
        BrokerSubject::new(&authorization, &target)
    }

    /// The external audit record schema (ADR-049): a change here changes
    /// what auditors read, so it must be deliberate.
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = BrokerAuditEvent {
            decision: BrokerAuditDecision::Denied,
            denial_reason: Some(BrokerDenialReason::CredentialUnavailable),
            request_id: "req_0123456789abcdef0123456789abcdef".to_owned(),
            subject: subject(),
            connector: "github".to_owned(),
            action: "issues.create".to_owned(),
            at_unix_ms: 7,
        };
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "denied",
                "denial_reason": "credential_unavailable",
                "request_id": "req_0123456789abcdef0123456789abcdef",
                "subject": {
                    "tenant": "tenant-a",
                    "workspace": "workspace-a",
                    "run": "run-a",
                    "lease_id": "lease-a",
                    "sandbox_id": "sandbox-a"
                },
                "connector": "github",
                "action": "issues.create",
                "at_unix_ms": 7
            })
        );
    }
}
