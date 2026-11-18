use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactErrorCode {
    InvalidRequest,
    NotFound,
    UnsupportedFile,
    TooLarge,
    ChecksumMismatch,
    MalwareDetected,
    IdentityExpired,
    Cancelled,
    ScannerUnavailable,
    QuarantineUnavailable,
    StoreUnavailable,
    AuditUnavailable,
    ClockUnavailable,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactRetrySafety {
    Safe,
    Never,
    Unsafe,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ArtifactError {
    code: ArtifactErrorCode,
    retry_safety: ArtifactRetrySafety,
    message: &'static str,
}

impl ArtifactError {
    pub(crate) const fn new(
        code: ArtifactErrorCode,
        retry_safety: ArtifactRetrySafety,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            retry_safety,
            message,
        }
    }

    pub(crate) const fn invalid_request() -> Self {
        Self::new(
            ArtifactErrorCode::InvalidRequest,
            ArtifactRetrySafety::Never,
            "artifact publish request is invalid",
        )
    }

    #[must_use]
    pub const fn code(&self) -> ArtifactErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> ArtifactRetrySafety {
        self.retry_safety
    }
}

impl fmt::Debug for ArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactError { redacted: true }")
    }
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for ArtifactError {}
