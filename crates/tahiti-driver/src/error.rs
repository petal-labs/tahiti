use std::{error::Error, fmt};

use tahiti_protocol::{ErrorCode, ErrorEnvelope, ProtocolVersion};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverErrorCode {
    InvalidRequest,
    UnknownDriver,
    Cancelled,
    Conflict,
    NotFound,
    InvalidTransition,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverError {
    code: DriverErrorCode,
    envelope: ErrorEnvelope,
}

impl DriverError {
    pub(crate) fn invalid_request() -> Self {
        Self::new(
            DriverErrorCode::InvalidRequest,
            ErrorCode::InvalidRequest,
            "sandbox driver request is invalid",
        )
    }

    pub(crate) fn unknown_driver() -> Self {
        Self::new(
            DriverErrorCode::UnknownDriver,
            ErrorCode::Configuration,
            "sandbox driver is not configured",
        )
    }

    pub(crate) fn cancelled() -> Self {
        Self::new(
            DriverErrorCode::Cancelled,
            ErrorCode::InvalidRequest,
            "sandbox operation was cancelled",
        )
    }

    pub(crate) fn conflict() -> Self {
        Self::new(
            DriverErrorCode::Conflict,
            ErrorCode::InvalidRequest,
            "sandbox specification conflicts with existing state",
        )
    }

    pub(crate) fn not_found() -> Self {
        Self::new(
            DriverErrorCode::NotFound,
            ErrorCode::InvalidRequest,
            "sandbox was not found",
        )
    }

    pub(crate) fn invalid_transition() -> Self {
        Self::new(
            DriverErrorCode::InvalidTransition,
            ErrorCode::InvalidRequest,
            "sandbox state transition is invalid",
        )
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            DriverErrorCode::Internal,
            ErrorCode::Internal,
            "sandbox driver failed",
        )
    }

    fn new(code: DriverErrorCode, protocol_code: ErrorCode, message: &str) -> Self {
        Self {
            code,
            envelope: ErrorEnvelope {
                version: ProtocolVersion::current(),
                code: protocol_code,
                message: message.to_owned(),
            },
        }
    }

    #[must_use]
    pub const fn code(&self) -> DriverErrorCode {
        self.code
    }

    #[must_use]
    pub const fn envelope(&self) -> &ErrorEnvelope {
        &self.envelope
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.envelope.message)
    }
}

impl Error for DriverError {}

#[cfg(test)]
mod tests {
    use super::{DriverError, DriverErrorCode};

    #[test]
    fn errors_are_stable_versioned_and_sanitized() {
        for (error, code, message) in [
            (
                DriverError::unknown_driver(),
                DriverErrorCode::UnknownDriver,
                "sandbox driver is not configured",
            ),
            (
                DriverError::cancelled(),
                DriverErrorCode::Cancelled,
                "sandbox operation was cancelled",
            ),
            (
                DriverError::internal(),
                DriverErrorCode::Internal,
                "sandbox driver failed",
            ),
        ] {
            assert_eq!(error.code(), code);
            assert_eq!(error.to_string(), message);
            assert_eq!(error.envelope().message, message);
            assert_eq!(
                error.envelope().version,
                tahiti_protocol::ProtocolVersion::current()
            );
        }
    }
}
