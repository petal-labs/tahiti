use std::{error::Error, fmt};

use tahiti_credentials::CredentialReference;
use zeroize::Zeroizing;

use crate::BrokerCancellationToken;

pub const MAX_OAUTH_TOKEN_LIFETIME_MS: u64 = 5 * 60 * 1_000;
const MIN_OAUTH_TOKEN_BYTES: usize = 16;
const MAX_OAUTH_TOKEN_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthTokenLifecycle {
    Issued,
    Refreshed,
}

pub struct OAuthAccessToken {
    value: Zeroizing<String>,
    expires_at_unix_ms: u64,
    lifecycle: OAuthTokenLifecycle,
}

impl OAuthAccessToken {
    /// Creates a broker-only bearer token with explicit expiry and lifecycle.
    ///
    /// # Errors
    ///
    /// Rejects malformed, unbounded, or non-expiring token values.
    pub fn new(
        value: String,
        expires_at_unix_ms: u64,
        lifecycle: OAuthTokenLifecycle,
    ) -> Result<Self, OAuthTokenError> {
        let value = Zeroizing::new(value);
        validate_token(value.as_str(), expires_at_unix_ms)?;
        Ok(Self {
            value,
            expires_at_unix_ms,
            lifecycle,
        })
    }

    /// Exposes the bearer value only to a trusted connector implementation.
    #[must_use]
    pub fn expose_to_connector(&self) -> &str {
        self.value.as_str()
    }

    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    #[must_use]
    pub const fn lifecycle(&self) -> OAuthTokenLifecycle {
        self.lifecycle
    }
}

fn validate_token(value: &str, expires_at_unix_ms: u64) -> Result<(), OAuthTokenError> {
    let valid_length = (MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES).contains(&value.len());
    let valid_chars = value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
    });
    if !valid_length || !valid_chars || expires_at_unix_ms == 0 {
        return Err(OAuthTokenError::invalid());
    }
    Ok(())
}

impl fmt::Debug for OAuthAccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuthAccessToken { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthTokenErrorCode {
    Invalid,
    Unavailable,
    RefreshFailed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OAuthTokenError {
    code: OAuthTokenErrorCode,
}

impl OAuthTokenError {
    const fn invalid() -> Self {
        Self {
            code: OAuthTokenErrorCode::Invalid,
        }
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            code: OAuthTokenErrorCode::Unavailable,
        }
    }

    #[must_use]
    pub const fn refresh_failed() -> Self {
        Self {
            code: OAuthTokenErrorCode::RefreshFailed,
        }
    }

    #[must_use]
    pub const fn code(&self) -> OAuthTokenErrorCode {
        self.code
    }
}

impl fmt::Debug for OAuthTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuthTokenError { redacted: true }")
    }
}

impl fmt::Display for OAuthTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuth token resolution failed")
    }
}

impl Error for OAuthTokenError {}

pub trait OAuthTokenResolver: Send + Sync {
    /// Resolves a short-lived token inside the trusted broker boundary.
    ///
    /// # Errors
    ///
    /// Returns a sanitized lifecycle error without exposing provider material.
    fn resolve(
        &self,
        credential: &CredentialReference,
        connector: &str,
        cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError>;
}
