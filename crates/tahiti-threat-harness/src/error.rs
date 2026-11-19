use std::{error::Error, fmt};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessErrorCode {
    InvalidRegistry,
    RegistryUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HarnessError {
    code: HarnessErrorCode,
    message: &'static str,
}

impl HarnessError {
    /// Creates the stable error used for invalid invocation or registry input.
    #[must_use]
    pub const fn invalid_registry() -> Self {
        Self {
            code: HarnessErrorCode::InvalidRegistry,
            message: "probe registry is invalid",
        }
    }

    /// Creates the stable error used when the registry cannot be read.
    #[must_use]
    pub const fn registry_unavailable() -> Self {
        Self {
            code: HarnessErrorCode::RegistryUnavailable,
            message: "probe registry is unavailable",
        }
    }

    #[must_use]
    pub const fn code(&self) -> HarnessErrorCode {
        self.code
    }

    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for HarnessError {}

#[cfg(test)]
mod tests {
    use super::{HarnessError, HarnessErrorCode};

    #[test]
    fn errors_expose_only_stable_sanitized_values() {
        let invalid = HarnessError::invalid_registry();
        assert_eq!(invalid.code(), HarnessErrorCode::InvalidRegistry);
        assert_eq!(invalid.message(), "probe registry is invalid");
        assert_eq!(invalid.to_string(), "probe registry is invalid");

        let unavailable = HarnessError::registry_unavailable();
        assert_eq!(unavailable.code(), HarnessErrorCode::RegistryUnavailable);
        assert_eq!(unavailable.message(), "probe registry is unavailable");
    }
}
