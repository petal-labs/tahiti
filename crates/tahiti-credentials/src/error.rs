use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialErrorCode {
    InvalidReference,
    InvalidMetadata,
    Unavailable,
    Configuration,
}

#[derive(Clone, Eq, PartialEq)]
pub struct CredentialError {
    code: CredentialErrorCode,
    message: &'static str,
}

impl CredentialError {
    pub(crate) const fn invalid_reference() -> Self {
        Self::new(
            CredentialErrorCode::InvalidReference,
            "credential reference is invalid",
        )
    }

    pub(crate) const fn invalid_metadata() -> Self {
        Self::new(
            CredentialErrorCode::InvalidMetadata,
            "credential metadata is invalid",
        )
    }

    pub(crate) const fn unavailable() -> Self {
        Self::new(
            CredentialErrorCode::Unavailable,
            "credential reference is unavailable",
        )
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            CredentialErrorCode::Configuration,
            "credential catalog configuration is invalid",
        )
    }

    const fn new(code: CredentialErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    #[must_use]
    pub const fn code(&self) -> CredentialErrorCode {
        self.code
    }
}

impl fmt::Debug for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialError { redacted: true }")
    }
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for CredentialError {}
