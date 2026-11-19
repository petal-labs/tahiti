use std::{error::Error, fmt, sync::Mutex};

use crate::AdmissionErrorCode;

/// The schema version of [`AdmissionAuditEvent`].
pub const ADMISSION_AUDIT_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionAuditDecision {
    Admitted,
    Rejected,
}

/// One image admission decision, recorded before the decision takes effect.
/// It names the image, the policy revision that decided, and the signing
/// keys relied on; it holds no attestation content.
#[derive(Clone, Eq, PartialEq)]
pub struct AdmissionAuditEvent {
    pub(crate) decision: AdmissionAuditDecision,
    pub(crate) reason: Option<AdmissionErrorCode>,
    pub(crate) repository: Option<String>,
    pub(crate) digest: Option<String>,
    pub(crate) policy_revision: u64,
    pub(crate) signers: Vec<String>,
    pub(crate) at_unix_ms: u64,
}

impl AdmissionAuditEvent {
    #[must_use]
    pub const fn version(&self) -> u16 {
        ADMISSION_AUDIT_VERSION
    }

    #[must_use]
    pub const fn decision(&self) -> AdmissionAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn reason(&self) -> Option<AdmissionErrorCode> {
        self.reason
    }

    /// Returns the repository, when the reference was well formed.
    #[must_use]
    pub fn repository(&self) -> Option<&str> {
        self.repository.as_deref()
    }

    /// Returns the digest, when the reference was digest-pinned.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Returns the key IDs whose signatures an admission relied on.
    #[must_use]
    pub fn signers(&self) -> &[String] {
        &self.signers
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

impl fmt::Debug for AdmissionAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdmissionAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionAuditError;

impl AdmissionAuditError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for AdmissionAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("image admission audit storage failed")
    }
}

impl Error for AdmissionAuditError {}

pub trait AdmissionAuditSink: Send + Sync {
    /// Records one admission decision outside the guest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable audit storage is unavailable.
    fn record(&self, event: &AdmissionAuditEvent) -> Result<(), AdmissionAuditError>;
}

#[derive(Default)]
pub struct InMemoryAdmissionAuditSink {
    events: Mutex<Vec<AdmissionAuditEvent>>,
}

impl InMemoryAdmissionAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a stable copy of recorded decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<AdmissionAuditEvent>, AdmissionAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| AdmissionAuditError)
    }
}

impl AdmissionAuditSink for InMemoryAdmissionAuditSink {
    fn record(&self, event: &AdmissionAuditEvent) -> Result<(), AdmissionAuditError> {
        self.events
            .lock()
            .map_err(|_error| AdmissionAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for InMemoryAdmissionAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryAdmissionAuditSink { redacted: true }")
    }
}
