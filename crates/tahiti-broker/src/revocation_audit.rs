use std::{error::Error, fmt, sync::Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationAuditDecision {
    Allowed,
    Revoked,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationTargetKind {
    Grant,
    Connector,
    Dependency,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct RevocationAuditEvent {
    decision: RevocationAuditDecision,
    target_kind: RevocationTargetKind,
    target: String,
    at_unix_ms: u64,
}

impl RevocationAuditEvent {
    pub(crate) fn new(
        decision: RevocationAuditDecision,
        target_kind: RevocationTargetKind,
        target: &str,
        at_unix_ms: u64,
    ) -> Self {
        Self {
            decision,
            target_kind,
            target: target.to_owned(),
            at_unix_ms,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> RevocationAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn target_kind(&self) -> RevocationTargetKind {
        self.target_kind
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for RevocationAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RevocationAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevocationAuditError;

impl RevocationAuditError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for RevocationAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("revocation audit storage failed")
    }
}

impl Error for RevocationAuditError {}

pub trait RevocationAuditSink: Send + Sync {
    /// Persists one external revocation decision.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when external audit storage is unavailable.
    fn record(&self, event: &RevocationAuditEvent) -> Result<(), RevocationAuditError>;
}

#[derive(Default)]
pub struct MemoryRevocationAuditSink {
    events: Mutex<Vec<RevocationAuditEvent>>,
}

impl MemoryRevocationAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a copy of recorded revocation decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<RevocationAuditEvent>, RevocationAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| RevocationAuditError)
    }
}

impl RevocationAuditSink for MemoryRevocationAuditSink {
    fn record(&self, event: &RevocationAuditEvent) -> Result<(), RevocationAuditError> {
        self.events
            .lock()
            .map_err(|_error| RevocationAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for MemoryRevocationAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryRevocationAuditSink { redacted: true }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The external audit record schema (ADR-049).
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = RevocationAuditEvent::new(
            RevocationAuditDecision::Revoked,
            RevocationTargetKind::Grant,
            "grant_0123456789abcdef0123456789abcdef",
            7,
        );
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "revoked",
                "target_kind": "grant",
                "target": "grant_0123456789abcdef0123456789abcdef",
                "at_unix_ms": 7
            })
        );
    }
}
