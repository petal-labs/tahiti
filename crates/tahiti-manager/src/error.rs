use std::{error::Error, fmt};

use tahiti_protocol::{ErrorCode, ErrorEnvelope, ProtocolVersion};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagerErrorCode {
    InvalidRequest,
    Conflict,
    NotFound,
    StaleLease,
    InvalidTransition,
    ExpiredAuthorization,
    Capacity,
    Reconciliation,
    RetriesExhausted,
    /// An operator named a sandbox that is live or still being retried.
    NotExhausted,
    /// The sandbox resource still runs, and the operator did not confirm
    /// its UID.
    ResourceUnconfirmed,
    Audit,
    Persistence,
    /// Another manager holds the state file (#146).
    StateHeld,
    /// The state is older than its rollback anchor, or another manager
    /// committed after it: a restored snapshot or a second writer (#146).
    StateRolledBack,
    Cancelled,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagerError {
    code: ManagerErrorCode,
    envelope: ErrorEnvelope,
}

impl ManagerError {
    pub(crate) fn invalid_request() -> Self {
        Self::new(
            ManagerErrorCode::InvalidRequest,
            ErrorCode::InvalidRequest,
            "manager request is invalid",
        )
    }

    pub(crate) fn conflict() -> Self {
        Self::new(
            ManagerErrorCode::Conflict,
            ErrorCode::InvalidRequest,
            "sandbox already has an active lease",
        )
    }

    pub(crate) fn not_found() -> Self {
        Self::new(
            ManagerErrorCode::NotFound,
            ErrorCode::Forbidden,
            "lease is unavailable",
        )
    }

    pub(crate) fn stale_lease() -> Self {
        Self::new(
            ManagerErrorCode::StaleLease,
            ErrorCode::Forbidden,
            "lease is no longer active",
        )
    }

    pub(crate) fn invalid_transition() -> Self {
        Self::new(
            ManagerErrorCode::InvalidTransition,
            ErrorCode::InvalidRequest,
            "sandbox state transition is invalid",
        )
    }

    pub(crate) fn expired_authorization() -> Self {
        Self::new(
            ManagerErrorCode::ExpiredAuthorization,
            ErrorCode::ExpiredIdentity,
            "authorization is expired",
        )
    }

    pub(crate) fn capacity() -> Self {
        Self::new(
            ManagerErrorCode::Capacity,
            ErrorCode::Internal,
            "manager capacity is exhausted",
        )
    }

    pub(crate) fn reconciliation() -> Self {
        Self::new(
            ManagerErrorCode::Reconciliation,
            ErrorCode::Internal,
            "sandbox reconciliation failed",
        )
    }

    pub(crate) fn retries_exhausted() -> Self {
        Self::new(
            ManagerErrorCode::RetriesExhausted,
            ErrorCode::Internal,
            "sandbox cleanup retry budget is exhausted",
        )
    }

    pub(crate) fn not_exhausted() -> Self {
        Self::new(
            ManagerErrorCode::NotExhausted,
            ErrorCode::LeaseConflict,
            "sandbox is live or its cleanup is still retrying",
        )
    }

    pub(crate) fn resource_unconfirmed() -> Self {
        Self::new(
            ManagerErrorCode::ResourceUnconfirmed,
            ErrorCode::LeaseConflict,
            "sandbox resource does not match the confirmed UID",
        )
    }

    pub(crate) fn audit() -> Self {
        Self::new(
            ManagerErrorCode::Audit,
            ErrorCode::Internal,
            "lifecycle audit storage failed",
        )
    }

    #[must_use]
    pub fn persistence() -> Self {
        Self::new(
            ManagerErrorCode::Persistence,
            ErrorCode::Internal,
            "manager state is unavailable",
        )
    }

    #[must_use]
    pub fn state_held() -> Self {
        Self::new(
            ManagerErrorCode::StateHeld,
            ErrorCode::Internal,
            "manager state is held by another manager",
        )
    }

    #[must_use]
    pub fn state_rolled_back() -> Self {
        Self::new(
            ManagerErrorCode::StateRolledBack,
            ErrorCode::Internal,
            "manager state is older than its rollback anchor",
        )
    }

    pub(crate) fn cancelled() -> Self {
        Self::new(
            ManagerErrorCode::Cancelled,
            ErrorCode::Internal,
            "manager operation was cancelled",
        )
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            ManagerErrorCode::Internal,
            ErrorCode::Internal,
            "manager operation failed",
        )
    }

    fn new(code: ManagerErrorCode, protocol_code: ErrorCode, message: &str) -> Self {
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
    pub const fn code(&self) -> ManagerErrorCode {
        self.code
    }

    #[must_use]
    pub const fn envelope(&self) -> &ErrorEnvelope {
        &self.envelope
    }
}

impl fmt::Display for ManagerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.envelope.message)
    }
}

impl Error for ManagerError {}
