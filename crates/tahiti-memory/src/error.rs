use std::{error::Error, fmt};

use serde::Serialize;
use tahiti_broker::BrokerRetrySafety;

/// The version of the external error envelope. It changes only when a code is
/// removed or its meaning changes; adding a code is not a breaking change.
pub const MEMORY_ERROR_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryErrorCode {
    InvalidRequest,
    Denied,
    AuditUnavailable,
    Configuration,
    Cancelled,
    CortexUnavailable,
    CortexRejected,
    VersionConflict,
    OutcomeUnknown,
    ResponseRejected,
    Internal,
}

impl MemoryErrorCode {
    /// Returns the stable wire name of this code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Denied => "denied",
            Self::AuditUnavailable => "audit_unavailable",
            Self::Configuration => "configuration",
            Self::Cancelled => "cancelled",
            Self::CortexUnavailable => "cortex_unavailable",
            Self::CortexRejected => "cortex_rejected",
            Self::VersionConflict => "version_conflict",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ResponseRejected => "response_rejected",
            Self::Internal => "internal",
        }
    }
}

/// A redacted memory broker error. Its message is static, so no namespace,
/// key, value, Cortex detail, or credential can reach it.
#[derive(Clone, Eq, PartialEq)]
pub struct MemoryError {
    code: MemoryErrorCode,
    retry_safety: BrokerRetrySafety,
    message: &'static str,
}

impl MemoryError {
    pub(crate) const fn invalid_request() -> Self {
        Self::new(
            MemoryErrorCode::InvalidRequest,
            BrokerRetrySafety::Never,
            "memory request is invalid",
        )
    }

    pub(crate) const fn denied() -> Self {
        Self::new(
            MemoryErrorCode::Denied,
            BrokerRetrySafety::Never,
            "memory access is not authorized",
        )
    }

    pub(crate) const fn audit_unavailable() -> Self {
        Self::new(
            MemoryErrorCode::AuditUnavailable,
            BrokerRetrySafety::Safe,
            "memory authorization audit is unavailable",
        )
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            MemoryErrorCode::Configuration,
            BrokerRetrySafety::Never,
            "memory namespace configuration is invalid",
        )
    }

    pub(crate) const fn cancelled() -> Self {
        Self::new(
            MemoryErrorCode::Cancelled,
            BrokerRetrySafety::Safe,
            "memory request was cancelled before dispatch",
        )
    }

    pub(crate) const fn cortex_unavailable() -> Self {
        Self::new(
            MemoryErrorCode::CortexUnavailable,
            BrokerRetrySafety::Safe,
            "memory service is unavailable",
        )
    }

    pub(crate) const fn cortex_rejected() -> Self {
        Self::new(
            MemoryErrorCode::CortexRejected,
            BrokerRetrySafety::Never,
            "memory service rejected the request",
        )
    }

    pub(crate) const fn version_conflict() -> Self {
        Self::new(
            MemoryErrorCode::VersionConflict,
            BrokerRetrySafety::Never,
            "memory value changed concurrently",
        )
    }

    pub(crate) const fn outcome_unknown(retry_safety: BrokerRetrySafety) -> Self {
        Self::new(
            MemoryErrorCode::OutcomeUnknown,
            retry_safety,
            "memory request outcome is unknown",
        )
    }

    pub(crate) const fn response_rejected(retry_safety: BrokerRetrySafety) -> Self {
        Self::new(
            MemoryErrorCode::ResponseRejected,
            retry_safety,
            "memory service response was rejected",
        )
    }

    pub(crate) const fn internal() -> Self {
        Self::new(
            MemoryErrorCode::Internal,
            BrokerRetrySafety::Safe,
            "memory authorization failed",
        )
    }

    const fn new(
        code: MemoryErrorCode,
        retry_safety: BrokerRetrySafety,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            retry_safety,
            message,
        }
    }

    #[must_use]
    pub const fn code(&self) -> MemoryErrorCode {
        self.code
    }

    /// States whether retrying may repeat a write that already happened.
    #[must_use]
    pub const fn retry_safety(&self) -> BrokerRetrySafety {
        self.retry_safety
    }

    /// Returns the versioned envelope an API returns for this error.
    #[must_use]
    pub const fn envelope(&self) -> MemoryErrorEnvelope {
        MemoryErrorEnvelope {
            version: MEMORY_ERROR_VERSION,
            code: self.code.as_str(),
            message: self.message,
            retry: match self.retry_safety {
                BrokerRetrySafety::Safe => "safe",
                BrokerRetrySafety::Unsafe => "unsafe",
                BrokerRetrySafety::Never => "never",
            },
        }
    }
}

impl fmt::Debug for MemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryError { redacted: true }")
    }
}

impl fmt::Display for MemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for MemoryError {}

/// The external form of a [`MemoryError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryErrorEnvelope {
    version: u16,
    code: &'static str,
    message: &'static str,
    retry: &'static str,
}
