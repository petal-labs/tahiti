use std::{error::Error, fmt};

use crate::BrokerRetrySafety;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerErrorCode {
    InvalidRequest,
    Denied,
    AuditUnavailable,
    Configuration,
    Internal,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerError {
    code: BrokerErrorCode,
    message: &'static str,
}

impl BrokerError {
    pub(crate) const fn invalid_request() -> Self {
        Self::new(BrokerErrorCode::InvalidRequest, "broker request is invalid")
    }

    pub(crate) const fn denied() -> Self {
        Self::new(BrokerErrorCode::Denied, "broker action is not authorized")
    }

    pub(crate) const fn audit_unavailable() -> Self {
        Self::new(
            BrokerErrorCode::AuditUnavailable,
            "broker authorization audit is unavailable",
        )
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            BrokerErrorCode::Configuration,
            "broker policy configuration is invalid",
        )
    }

    pub(crate) const fn internal() -> Self {
        Self::new(BrokerErrorCode::Internal, "broker authorization failed")
    }

    const fn new(code: BrokerErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    #[must_use]
    pub const fn code(&self) -> BrokerErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> BrokerRetrySafety {
        match self.code {
            BrokerErrorCode::AuditUnavailable | BrokerErrorCode::Internal => {
                BrokerRetrySafety::Safe
            }
            BrokerErrorCode::InvalidRequest
            | BrokerErrorCode::Denied
            | BrokerErrorCode::Configuration => BrokerRetrySafety::Never,
        }
    }
}

impl fmt::Debug for BrokerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerError { redacted: true }")
    }
}

impl fmt::Display for BrokerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for BrokerError {}
