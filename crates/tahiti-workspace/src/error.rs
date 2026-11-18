use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeErrorCode {
    InvalidRequest,
    NotFound,
    Conflict,
    Integrity,
    IdentityExpired,
    KeyUnavailable,
    BackendUnavailable,
    AuditUnavailable,
    ClockUnavailable,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeRetrySafety {
    Safe,
    Never,
    Unsafe,
}

#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceVolumeError {
    code: VolumeErrorCode,
    retry_safety: VolumeRetrySafety,
    message: &'static str,
}

impl WorkspaceVolumeError {
    pub(crate) const fn new(
        code: VolumeErrorCode,
        retry_safety: VolumeRetrySafety,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            retry_safety,
            message,
        }
    }

    #[must_use]
    pub const fn code(&self) -> VolumeErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> VolumeRetrySafety {
        self.retry_safety
    }

    pub(crate) const fn invalid_request() -> Self {
        Self::new(
            VolumeErrorCode::InvalidRequest,
            VolumeRetrySafety::Never,
            "workspace volume request is invalid",
        )
    }
}

impl fmt::Debug for WorkspaceVolumeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceVolumeError { redacted: true }")
    }
}

impl fmt::Display for WorkspaceVolumeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for WorkspaceVolumeError {}
