use std::{error::Error, fmt};

use serde::{Deserialize, Serialize};
use tahiti_protocol::{ErrorCode, ErrorEnvelope, ProtocolVersion};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestChannelErrorCode {
    Forbidden,
    Expired,
    Unauthenticated,
    Unavailable,
    InvalidResponse,
    InvalidBundle,
    InvalidRequest,
    InvalidConfiguration,
    Audit,
    Rejected,
    NotFound,
    NotADirectory,
    IsADirectory,
    UnsupportedFileType,
    AlreadyExists,
    QuotaExceeded,
    ChecksumMismatch,
    /// Written content may be visible but is not confirmed durable.
    Unconfirmed,
    Privileged,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestChannelError {
    code: GuestChannelErrorCode,
    envelope: ErrorEnvelope,
}

impl GuestChannelError {
    pub(crate) fn forbidden() -> Self {
        Self::new(
            GuestChannelErrorCode::Forbidden,
            ErrorCode::Forbidden,
            "guest channel is not authorized",
        )
    }

    pub(crate) fn expired() -> Self {
        Self::new(
            GuestChannelErrorCode::Expired,
            ErrorCode::ExpiredIdentity,
            "guest channel credential is expired",
        )
    }

    pub(crate) fn unauthenticated() -> Self {
        Self::new(
            GuestChannelErrorCode::Unauthenticated,
            ErrorCode::InvalidIdentity,
            "guest channel peer is not authenticated",
        )
    }

    pub(crate) fn unavailable() -> Self {
        Self::new(
            GuestChannelErrorCode::Unavailable,
            ErrorCode::Internal,
            "guest channel is unavailable",
        )
    }

    pub(crate) fn invalid_response() -> Self {
        Self::new(
            GuestChannelErrorCode::InvalidResponse,
            ErrorCode::InvalidRequest,
            "guest channel response is invalid",
        )
    }

    pub(crate) fn invalid_bundle() -> Self {
        Self::new(
            GuestChannelErrorCode::InvalidBundle,
            ErrorCode::Configuration,
            "guest credential bundle is invalid",
        )
    }

    pub(crate) fn invalid_request() -> Self {
        Self::new(
            GuestChannelErrorCode::InvalidRequest,
            ErrorCode::InvalidRequest,
            "guest channel request is invalid",
        )
    }

    pub(crate) fn invalid_configuration() -> Self {
        Self::new(
            GuestChannelErrorCode::InvalidConfiguration,
            ErrorCode::Configuration,
            "guest exec configuration is invalid",
        )
    }

    pub(crate) fn audit() -> Self {
        Self::new(
            GuestChannelErrorCode::Audit,
            ErrorCode::Internal,
            "audit storage failed",
        )
    }

    pub(crate) fn rejected() -> Self {
        Self::new(
            GuestChannelErrorCode::Rejected,
            ErrorCode::Forbidden,
            "guest rejected the request",
        )
    }

    pub(crate) fn not_found() -> Self {
        Self::new(
            GuestChannelErrorCode::NotFound,
            ErrorCode::InvalidRequest,
            "workspace path was not found",
        )
    }

    pub(crate) fn not_a_directory() -> Self {
        Self::new(
            GuestChannelErrorCode::NotADirectory,
            ErrorCode::InvalidRequest,
            "workspace path is not a directory",
        )
    }

    pub(crate) fn is_a_directory() -> Self {
        Self::new(
            GuestChannelErrorCode::IsADirectory,
            ErrorCode::InvalidRequest,
            "workspace path is a directory",
        )
    }

    pub(crate) fn unsupported_file_type() -> Self {
        Self::new(
            GuestChannelErrorCode::UnsupportedFileType,
            ErrorCode::InvalidRequest,
            "workspace path has an unsupported file type",
        )
    }

    pub(crate) fn already_exists() -> Self {
        Self::new(
            GuestChannelErrorCode::AlreadyExists,
            ErrorCode::InvalidRequest,
            "workspace path already exists",
        )
    }

    pub(crate) fn quota_exceeded() -> Self {
        Self::new(
            GuestChannelErrorCode::QuotaExceeded,
            ErrorCode::Internal,
            "workspace disk quota is exhausted",
        )
    }

    pub(crate) fn checksum_mismatch() -> Self {
        Self::new(
            GuestChannelErrorCode::ChecksumMismatch,
            ErrorCode::InvalidRequest,
            "written content does not match its checksum",
        )
    }

    pub(crate) fn unconfirmed() -> Self {
        Self::new(
            GuestChannelErrorCode::Unconfirmed,
            ErrorCode::Unconfirmed,
            "written content may be visible but is not confirmed durable",
        )
    }

    pub(crate) fn privileged() -> Self {
        Self::new(
            GuestChannelErrorCode::Privileged,
            ErrorCode::Configuration,
            "guest helper environment is privileged",
        )
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            GuestChannelErrorCode::Internal,
            ErrorCode::Internal,
            "guest channel operation failed",
        )
    }

    fn new(code: GuestChannelErrorCode, protocol_code: ErrorCode, message: &str) -> Self {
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
    pub const fn code(&self) -> GuestChannelErrorCode {
        self.code
    }

    #[must_use]
    pub const fn envelope(&self) -> &ErrorEnvelope {
        &self.envelope
    }
}

impl fmt::Display for GuestChannelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.envelope.message)
    }
}

impl Error for GuestChannelError {}
