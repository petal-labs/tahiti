use std::{error::Error, fmt};

use tahiti_protocol::{ErrorCode, ErrorEnvelope, ProtocolVersion};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthError {
    envelope: ErrorEnvelope,
}

impl AuthError {
    #[must_use]
    pub fn envelope(&self) -> &ErrorEnvelope {
        &self.envelope
    }

    pub(crate) fn new(code: ErrorCode) -> Self {
        let message = match code {
            ErrorCode::MissingCredential => "workload credential is required",
            ErrorCode::InvalidIdentity => "workload identity is invalid",
            ErrorCode::ExpiredIdentity => "workload identity is expired",
            ErrorCode::UntrustedIdentity => "request contains an untrusted identity assertion",
            ErrorCode::Forbidden => "request is not authorized",
            ErrorCode::Configuration => "authorization policy is invalid",
            _ => "authentication failed",
        };
        Self {
            envelope: ErrorEnvelope {
                version: ProtocolVersion::current(),
                code,
                message: message.to_owned(),
            },
        }
    }

    pub(crate) fn missing_credential() -> Self {
        Self::new(ErrorCode::MissingCredential)
    }

    pub(crate) fn invalid_identity() -> Self {
        Self::new(ErrorCode::InvalidIdentity)
    }

    pub(crate) fn expired_identity() -> Self {
        Self::new(ErrorCode::ExpiredIdentity)
    }

    pub(crate) fn untrusted_identity() -> Self {
        Self::new(ErrorCode::UntrustedIdentity)
    }

    pub(crate) fn forbidden() -> Self {
        Self::new(ErrorCode::Forbidden)
    }

    pub(crate) fn configuration() -> Self {
        Self::new(ErrorCode::Configuration)
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.envelope.message)
    }
}

impl Error for AuthError {}
