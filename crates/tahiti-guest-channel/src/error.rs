use std::{error::Error, fmt};

use tahiti_protocol::{ErrorCode, ErrorEnvelope, ProtocolVersion};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestChannelErrorCode {
    Forbidden,
    Expired,
    Unauthenticated,
    Unavailable,
    InvalidResponse,
    InvalidBundle,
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
