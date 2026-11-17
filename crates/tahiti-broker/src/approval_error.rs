use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalErrorCode {
    InvalidInput,
    Denied,
    AuditUnavailable,
    StoreUnavailable,
    ClockUnavailable,
    Configuration,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ApprovalError {
    code: ApprovalErrorCode,
    message: &'static str,
}

impl ApprovalError {
    pub(crate) const fn invalid_input() -> Self {
        Self::new(ApprovalErrorCode::InvalidInput, "approval input is invalid")
    }

    pub(crate) const fn denied() -> Self {
        Self::new(ApprovalErrorCode::Denied, "approval grant is unavailable")
    }

    pub(crate) const fn audit_unavailable() -> Self {
        Self::new(
            ApprovalErrorCode::AuditUnavailable,
            "approval audit is unavailable",
        )
    }

    pub(crate) const fn store_unavailable() -> Self {
        Self::new(
            ApprovalErrorCode::StoreUnavailable,
            "approval state is unavailable",
        )
    }

    pub(crate) const fn clock_unavailable() -> Self {
        Self::new(
            ApprovalErrorCode::ClockUnavailable,
            "trusted approval time is unavailable",
        )
    }

    pub(crate) const fn configuration() -> Self {
        Self::new(
            ApprovalErrorCode::Configuration,
            "approval configuration is invalid",
        )
    }

    const fn new(code: ApprovalErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    #[must_use]
    pub const fn code(&self) -> ApprovalErrorCode {
        self.code
    }
}

impl fmt::Debug for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalError { redacted: true }")
    }
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for ApprovalError {}
