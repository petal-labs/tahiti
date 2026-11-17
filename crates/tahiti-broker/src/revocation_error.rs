use std::{error::Error, fmt};

use crate::BrokerRetrySafety;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationErrorCode {
    InvalidInput,
    Revoked,
    StoreUnavailable,
    AuditUnavailable,
    ClockUnavailable,
    Configuration,
}

#[derive(Clone, Eq, PartialEq)]
pub struct RevocationError {
    code: RevocationErrorCode,
    message: &'static str,
}

impl RevocationError {
    pub(crate) const fn invalid_input() -> Self {
        Self::new(
            RevocationErrorCode::InvalidInput,
            "revocation input is invalid",
        )
    }

    pub(crate) const fn revoked() -> Self {
        Self::new(RevocationErrorCode::Revoked, "broker authority is revoked")
    }

    pub(crate) const fn store_unavailable() -> Self {
        Self::new(
            RevocationErrorCode::StoreUnavailable,
            "revocation state is unavailable",
        )
    }

    pub(crate) const fn audit_unavailable() -> Self {
        Self::new(
            RevocationErrorCode::AuditUnavailable,
            "revocation audit is unavailable",
        )
    }

    pub(crate) const fn clock_unavailable() -> Self {
        Self::new(
            RevocationErrorCode::ClockUnavailable,
            "trusted revocation time is unavailable",
        )
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            RevocationErrorCode::Configuration,
            "revocation configuration is invalid",
        )
    }

    const fn new(code: RevocationErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    #[must_use]
    pub const fn code(&self) -> RevocationErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> BrokerRetrySafety {
        match self.code {
            RevocationErrorCode::StoreUnavailable
            | RevocationErrorCode::AuditUnavailable
            | RevocationErrorCode::ClockUnavailable => BrokerRetrySafety::Safe,
            RevocationErrorCode::InvalidInput
            | RevocationErrorCode::Revoked
            | RevocationErrorCode::Configuration => BrokerRetrySafety::Never,
        }
    }
}

impl fmt::Debug for RevocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RevocationError { redacted: true }")
    }
}

impl fmt::Display for RevocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for RevocationError {}
