use std::{error::Error, fmt};

use serde::{Deserialize, Serialize};

use crate::{ProtocolVersion, Validate};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    MessageTooLarge,
    IncompatibleVersion,
    Internal,
    MissingCredential,
    InvalidIdentity,
    ExpiredIdentity,
    UntrustedIdentity,
    Forbidden,
    Configuration,
    /// The named lease is not the sandbox's current active lease.
    StaleLease,
    /// The sandbox already has an active lease from another claim.
    LeaseConflict,
    /// A write failed after its content may have become visible (1.8).
    Unconfirmed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorEnvelope {
    pub version: ProtocolVersion,
    pub code: ErrorCode,
    pub message: String,
}

impl Validate for ErrorEnvelope {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        if self.message.is_empty() || self.message.len() > 1_024 {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolError {
    envelope: ErrorEnvelope,
}

impl ProtocolError {
    #[must_use]
    pub fn envelope(&self) -> &ErrorEnvelope {
        &self.envelope
    }

    pub(crate) fn invalid_request() -> Self {
        Self::new(ErrorCode::InvalidRequest, "request is invalid")
    }

    pub(crate) fn message_too_large() -> Self {
        Self::new(
            ErrorCode::MessageTooLarge,
            "request exceeds the 65536-byte protocol limit",
        )
    }

    pub(crate) fn incompatible_version() -> Self {
        Self::new(
            ErrorCode::IncompatibleVersion,
            "protocol major version is not supported",
        )
    }

    pub(crate) fn internal() -> Self {
        Self::new(ErrorCode::Internal, "protocol encoding failed")
    }

    fn new(code: ErrorCode, message: &str) -> Self {
        Self {
            envelope: ErrorEnvelope {
                version: ProtocolVersion::current(),
                code,
                message: message.to_owned(),
            },
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.envelope.message)
    }
}

impl Error for ProtocolError {}
