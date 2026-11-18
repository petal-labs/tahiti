use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserErrorCode {
    InvalidRequest,
    NotFound,
    Conflict,
    CapacityExceeded,
    Integrity,
    IdentityExpired,
    KeyUnavailable,
    ProfileUnavailable,
    LaunchFailed,
    BrowserUnavailable,
    AuditUnavailable,
    ClockUnavailable,
    LeaseInvalid,
    LeaseUnavailable,
    ElementExpired,
    SnapshotTooLarge,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserRetrySafety {
    Safe,
    Never,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrowserError {
    code: BrowserErrorCode,
    retry_safety: BrowserRetrySafety,
    message: &'static str,
}

impl BrowserError {
    const fn new(
        code: BrowserErrorCode,
        retry_safety: BrowserRetrySafety,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            retry_safety,
            message,
        }
    }

    #[must_use]
    pub const fn code(&self) -> BrowserErrorCode {
        self.code
    }

    #[must_use]
    pub const fn retry_safety(&self) -> BrowserRetrySafety {
        self.retry_safety
    }

    pub(crate) const fn invalid_request() -> Self {
        Self::new(
            BrowserErrorCode::InvalidRequest,
            BrowserRetrySafety::Never,
            "browser request is invalid",
        )
    }

    pub(crate) const fn not_found() -> Self {
        Self::new(
            BrowserErrorCode::NotFound,
            BrowserRetrySafety::Never,
            "browser session was not found",
        )
    }

    pub(crate) const fn conflict() -> Self {
        Self::new(
            BrowserErrorCode::Conflict,
            BrowserRetrySafety::Never,
            "browser profile is already in use",
        )
    }

    pub(crate) const fn capacity_exceeded() -> Self {
        Self::new(
            BrowserErrorCode::CapacityExceeded,
            BrowserRetrySafety::Safe,
            "browser session capacity is exhausted",
        )
    }

    pub(crate) const fn integrity() -> Self {
        Self::new(
            BrowserErrorCode::Integrity,
            BrowserRetrySafety::Never,
            "browser profile integrity verification failed",
        )
    }

    pub(crate) const fn identity_expired() -> Self {
        Self::new(
            BrowserErrorCode::IdentityExpired,
            BrowserRetrySafety::Never,
            "browser identity is expired",
        )
    }

    pub(crate) const fn key_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::KeyUnavailable,
            BrowserRetrySafety::Safe,
            "browser profile key reference is unavailable",
        )
    }

    pub(crate) const fn profile_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::ProfileUnavailable,
            BrowserRetrySafety::Safe,
            "browser profile store is unavailable",
        )
    }

    pub(crate) const fn launch_failed() -> Self {
        Self::new(
            BrowserErrorCode::LaunchFailed,
            BrowserRetrySafety::Safe,
            "browser process could not be started",
        )
    }

    pub(crate) const fn browser_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::BrowserUnavailable,
            BrowserRetrySafety::Safe,
            "browser process is unavailable",
        )
    }

    pub(crate) const fn audit_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::AuditUnavailable,
            BrowserRetrySafety::Safe,
            "browser audit is unavailable",
        )
    }

    pub(crate) const fn clock_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::ClockUnavailable,
            BrowserRetrySafety::Safe,
            "trusted browser broker time is unavailable",
        )
    }

    pub(crate) const fn lease_invalid() -> Self {
        Self::new(
            BrowserErrorCode::LeaseInvalid,
            BrowserRetrySafety::Never,
            "sandbox lease is not active for this caller",
        )
    }

    pub(crate) const fn lease_unavailable() -> Self {
        Self::new(
            BrowserErrorCode::LeaseUnavailable,
            BrowserRetrySafety::Safe,
            "sandbox lease state is unavailable",
        )
    }

    pub(crate) const fn element_expired() -> Self {
        Self::new(
            BrowserErrorCode::ElementExpired,
            BrowserRetrySafety::Never,
            "browser element reference is expired",
        )
    }

    pub(crate) const fn snapshot_too_large() -> Self {
        Self::new(
            BrowserErrorCode::SnapshotTooLarge,
            BrowserRetrySafety::Never,
            "browser accessibility tree exceeds broker limits",
        )
    }

    pub(crate) const fn cancelled() -> Self {
        Self::new(
            BrowserErrorCode::Cancelled,
            BrowserRetrySafety::Safe,
            "browser operation was cancelled",
        )
    }
}

impl fmt::Debug for BrowserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserError { redacted: true }")
    }
}

impl fmt::Display for BrowserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for BrowserError {}
