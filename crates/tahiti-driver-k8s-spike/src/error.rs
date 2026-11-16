use std::{error::Error, fmt};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverErrorCode {
    InvalidConfig,
    UnsupportedRuntimeClass,
    CommandFailed,
    SecurityInvariantFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverError {
    code: DriverErrorCode,
    message: &'static str,
}

impl DriverError {
    #[doc(hidden)]
    #[must_use]
    pub const fn invalid_for_cli() -> Self {
        Self::invalid_config()
    }
    pub(crate) const fn invalid_config() -> Self {
        Self::new(
            DriverErrorCode::InvalidConfig,
            "conformance configuration is invalid",
        )
    }
    pub(crate) const fn unsupported_runtime() -> Self {
        Self::new(
            DriverErrorCode::UnsupportedRuntimeClass,
            "declared RuntimeClass is unavailable",
        )
    }
    pub(crate) const fn command_failed() -> Self {
        Self::new(DriverErrorCode::CommandFailed, "conformance command failed")
    }
    pub(crate) const fn security_invariant() -> Self {
        Self::new(
            DriverErrorCode::SecurityInvariantFailed,
            "sandbox security invariant failed",
        )
    }
    const fn new(code: DriverErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }
    #[must_use]
    pub const fn code(&self) -> DriverErrorCode {
        self.code
    }
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}
impl Error for DriverError {}

#[cfg(test)]
mod tests {
    use super::{DriverError, DriverErrorCode};

    #[test]
    fn errors_are_stable_and_sanitized() {
        for (error, code, message) in [
            (
                DriverError::invalid_config(),
                DriverErrorCode::InvalidConfig,
                "conformance configuration is invalid",
            ),
            (
                DriverError::unsupported_runtime(),
                DriverErrorCode::UnsupportedRuntimeClass,
                "declared RuntimeClass is unavailable",
            ),
            (
                DriverError::command_failed(),
                DriverErrorCode::CommandFailed,
                "conformance command failed",
            ),
            (
                DriverError::security_invariant(),
                DriverErrorCode::SecurityInvariantFailed,
                "sandbox security invariant failed",
            ),
        ] {
            assert_eq!(error.code(), code);
            assert_eq!(error.message(), message);
            assert_eq!(error.to_string(), message);
        }
    }
}
