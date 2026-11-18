use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerRetrySafety {
    Safe,
    Unsafe,
    Never,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerExecutionErrorCode {
    Configuration,
    ClockUnavailable,
    AuthorizationExpired,
    Revoked,
    RevocationUnavailable,
    CredentialUnavailable,
    CredentialRefreshFailed,
    TokenInvalid,
    Cancelled,
    ConnectorUnavailable,
    ConnectorRejected,
    ConnectorOutcomeUnknown,
    ResponseRejected,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerExecutionError {
    code: BrokerExecutionErrorCode,
    retry_safety: BrokerRetrySafety,
    message: &'static str,
}

impl BrokerExecutionError {
    pub(crate) const fn new(
        code: BrokerExecutionErrorCode,
        retry_safety: BrokerRetrySafety,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            retry_safety,
            message,
        }
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            BrokerExecutionErrorCode::Configuration,
            BrokerRetrySafety::Never,
            "broker execution configuration is invalid",
        )
    }

    #[must_use]
    pub const fn code(&self) -> BrokerExecutionErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> BrokerRetrySafety {
        self.retry_safety
    }
}

impl fmt::Debug for BrokerExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerExecutionError { redacted: true }")
    }
}

impl fmt::Display for BrokerExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for BrokerExecutionError {}
