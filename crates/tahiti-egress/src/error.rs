use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressErrorCode {
    /// Proxy certificate material is unusable, expired, or from another
    /// authority.
    InvalidIdentity,
    /// A grant is expired, misbound, or for a lease that is not live.
    InvalidGrant,
    /// The host trust store has no usable root for verifying destinations.
    InvalidConfiguration,
    Unavailable,
    Internal,
}

/// Proxy-side error with a fixed message that never includes identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressError {
    code: EgressErrorCode,
}

impl EgressError {
    pub(crate) const fn invalid_identity() -> Self {
        Self {
            code: EgressErrorCode::InvalidIdentity,
        }
    }

    pub(crate) const fn invalid_grant() -> Self {
        Self {
            code: EgressErrorCode::InvalidGrant,
        }
    }

    pub(crate) const fn unavailable() -> Self {
        Self {
            code: EgressErrorCode::Unavailable,
        }
    }

    pub(crate) const fn invalid_configuration() -> Self {
        Self {
            code: EgressErrorCode::InvalidConfiguration,
        }
    }

    pub(crate) const fn internal() -> Self {
        Self {
            code: EgressErrorCode::Internal,
        }
    }

    #[must_use]
    pub const fn code(&self) -> EgressErrorCode {
        self.code
    }
}

impl fmt::Display for EgressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.code {
            EgressErrorCode::InvalidIdentity => "egress proxy identity is invalid",
            EgressErrorCode::InvalidGrant => "egress grant is invalid",
            EgressErrorCode::InvalidConfiguration => "egress proxy configuration is invalid",
            EgressErrorCode::Unavailable => "egress proxy is unavailable",
            EgressErrorCode::Internal => "egress proxy operation failed",
        })
    }
}

impl Error for EgressError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressClientErrorCode {
    /// Mutual TLS failed: no, expired, or foreign certificate.
    Unauthenticated,
    /// The proxy refused the identity or the destination (403).
    Denied,
    /// The request was malformed (400 or 405).
    Rejected,
    /// A workspace egress budget is spent (429).
    QuotaExceeded,
    Unavailable,
    InvalidResponse,
    Internal,
}

/// Guest-side error with a fixed message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressClientError {
    code: EgressClientErrorCode,
}

impl EgressClientError {
    const fn new(code: EgressClientErrorCode) -> Self {
        Self { code }
    }

    pub(crate) const fn unauthenticated() -> Self {
        Self::new(EgressClientErrorCode::Unauthenticated)
    }

    pub(crate) const fn denied() -> Self {
        Self::new(EgressClientErrorCode::Denied)
    }

    pub(crate) const fn rejected() -> Self {
        Self::new(EgressClientErrorCode::Rejected)
    }

    pub(crate) const fn quota_exceeded() -> Self {
        Self::new(EgressClientErrorCode::QuotaExceeded)
    }

    pub(crate) const fn unavailable() -> Self {
        Self::new(EgressClientErrorCode::Unavailable)
    }

    pub(crate) const fn invalid_response() -> Self {
        Self::new(EgressClientErrorCode::InvalidResponse)
    }

    pub(crate) const fn internal() -> Self {
        Self::new(EgressClientErrorCode::Internal)
    }

    #[must_use]
    pub const fn code(&self) -> EgressClientErrorCode {
        self.code
    }
}

impl fmt::Display for EgressClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.code {
            EgressClientErrorCode::Unauthenticated => "egress proxy authentication failed",
            EgressClientErrorCode::Denied => "egress was denied",
            EgressClientErrorCode::Rejected => "egress request was rejected",
            EgressClientErrorCode::QuotaExceeded => "egress budget is exhausted",
            EgressClientErrorCode::Unavailable => "egress proxy is unavailable",
            EgressClientErrorCode::InvalidResponse => "egress proxy response is invalid",
            EgressClientErrorCode::Internal => "egress client operation failed",
        })
    }
}

impl Error for EgressClientError {}
