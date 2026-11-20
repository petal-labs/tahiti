use std::{error::Error, fmt, sync::Mutex};

use crate::BrokerSubject;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAuditDecision {
    Consumed,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDenialReason {
    Unavailable,
    Expired,
    Exhausted,
    Scope,
    Input,
    Revoked,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct ApprovalAuditEvent {
    decision: ApprovalAuditDecision,
    denial_reason: Option<ApprovalDenialReason>,
    grant_id: String,
    subject: BrokerSubject,
    remaining_uses: Option<u16>,
    at_unix_ms: u64,
}

impl ApprovalAuditEvent {
    pub(crate) fn consumed(
        grant_id: &str,
        subject: BrokerSubject,
        remaining_uses: u16,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision: ApprovalAuditDecision::Consumed,
            denial_reason: None,
            grant_id: grant_id.to_owned(),
            subject,
            remaining_uses: Some(remaining_uses),
            at_unix_ms,
        }
    }

    pub(crate) fn denied(
        grant_id: &str,
        subject: BrokerSubject,
        reason: ApprovalDenialReason,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision: ApprovalAuditDecision::Denied,
            denial_reason: Some(reason),
            grant_id: grant_id.to_owned(),
            subject,
            remaining_uses: None,
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> ApprovalAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn denial_reason(&self) -> Option<ApprovalDenialReason> {
        self.denial_reason
    }

    #[must_use]
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    #[must_use]
    pub const fn subject(&self) -> &BrokerSubject {
        &self.subject
    }

    #[must_use]
    pub const fn remaining_uses(&self) -> Option<u16> {
        self.remaining_uses
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for ApprovalAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalAuditError;

impl ApprovalAuditError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for ApprovalAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("approval audit storage failed")
    }
}

impl Error for ApprovalAuditError {}

pub trait ApprovalAuditSink: Send + Sync {
    /// Persists one external approval consumption decision.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), ApprovalAuditError>;
}

#[derive(Default)]
pub struct MemoryApprovalAuditSink {
    events: Mutex<Vec<ApprovalAuditEvent>>,
}

impl MemoryApprovalAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a stable copy of recorded decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<ApprovalAuditEvent>, ApprovalAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| ApprovalAuditError)
    }
}

impl ApprovalAuditSink for MemoryApprovalAuditSink {
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), ApprovalAuditError> {
        self.events
            .lock()
            .map_err(|_error| ApprovalAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryApprovalAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryApprovalAuditSink { redacted: true }")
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

    /// The external audit record schema (ADR-049).
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = ApprovalAuditEvent {
            decision: ApprovalAuditDecision::Consumed,
            denial_reason: None,
            grant_id: "grant_0123456789abcdef0123456789abcdef".to_owned(),
            subject: subject(),
            remaining_uses: Some(0),
            at_unix_ms: 7,
        };
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "consumed",
                "denial_reason": null,
                "grant_id": "grant_0123456789abcdef0123456789abcdef",
                "subject": {
                    "tenant": "tenant-a",
                    "workspace": "workspace-a",
                    "run": "run-a",
                    "lease_id": "lease-a",
                    "sandbox_id": "sandbox-a"
                },
                "remaining_uses": 0,
                "at_unix_ms": 7
            })
        );
    }
}
