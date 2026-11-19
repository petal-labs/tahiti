use std::{error::Error, fmt};

use serde::Serialize;

/// The version of the external error envelope.
pub const ADMISSION_ERROR_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionErrorCode {
    InvalidReference,
    MutableReference,
    UntrustedRepository,
    Revoked,
    Unsigned,
    MissingProvenance,
    MissingSbom,
    MissingVulnerabilityScan,
    StaleVulnerabilityScan,
    CriticalVulnerability,
    InvalidAttestations,
    Configuration,
    PolicyRollback,
    AuditUnavailable,
    AttestationsUnavailable,
    Internal,
}

impl AdmissionErrorCode {
    /// Returns the stable wire name of this code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidReference => "invalid_reference",
            Self::MutableReference => "mutable_reference",
            Self::UntrustedRepository => "untrusted_repository",
            Self::Revoked => "revoked",
            Self::Unsigned => "unsigned",
            Self::MissingProvenance => "missing_provenance",
            Self::MissingSbom => "missing_sbom",
            Self::MissingVulnerabilityScan => "missing_vulnerability_scan",
            Self::StaleVulnerabilityScan => "stale_vulnerability_scan",
            Self::CriticalVulnerability => "critical_vulnerability",
            Self::InvalidAttestations => "invalid_attestations",
            Self::Configuration => "configuration",
            Self::PolicyRollback => "policy_rollback",
            Self::AuditUnavailable => "audit_unavailable",
            Self::AttestationsUnavailable => "attestations_unavailable",
            Self::Internal => "internal",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::InvalidReference => "sandbox image reference is invalid",
            Self::MutableReference => "sandbox image must be pinned by digest",
            Self::UntrustedRepository => "sandbox image repository is not trusted",
            Self::Revoked => "sandbox image is revoked",
            Self::Unsigned => "sandbox image has no trusted signature",
            Self::MissingProvenance => "sandbox image has no trusted provenance",
            Self::MissingSbom => "sandbox image has no signed SBOM",
            Self::MissingVulnerabilityScan => "sandbox image has no signed vulnerability scan",
            Self::StaleVulnerabilityScan => "sandbox image vulnerability scan is stale",
            Self::CriticalVulnerability => "sandbox image has a prohibited critical vulnerability",
            Self::InvalidAttestations => "sandbox image attestations exceed their limits",
            Self::Configuration => "image trust policy is invalid",
            Self::PolicyRollback => "image trust policy revision must increase",
            Self::AuditUnavailable => "image admission audit is unavailable",
            Self::AttestationsUnavailable => "sandbox image attestations are unavailable",
            Self::Internal => "image admission failed",
        }
    }
}

/// A redacted admission error with a static message.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AdmissionError {
    code: AdmissionErrorCode,
}

impl AdmissionError {
    pub(crate) const fn new(code: AdmissionErrorCode) -> Self {
        Self { code }
    }

    #[must_use]
    pub const fn code(&self) -> AdmissionErrorCode {
        self.code
    }

    /// Returns the versioned envelope an API returns for this error.
    #[must_use]
    pub const fn envelope(&self) -> AdmissionErrorEnvelope {
        AdmissionErrorEnvelope {
            version: ADMISSION_ERROR_VERSION,
            code: self.code.as_str(),
            message: self.code.message(),
        }
    }
}

impl fmt::Debug for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdmissionError { redacted: true }")
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl Error for AdmissionError {}

/// The external form of an [`AdmissionError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AdmissionErrorEnvelope {
    version: u16,
    code: &'static str,
    message: &'static str,
}
