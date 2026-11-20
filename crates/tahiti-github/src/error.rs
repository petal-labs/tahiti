use std::{error::Error, fmt};

use tahiti_azure::{AzureError, AzureErrorKind};

/// A sanitized GitHub adapter error. None carries a token, a JWT, a
/// response body, or approved input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitHubError {
    kind: AzureErrorKind,
}

impl GitHubError {
    #[must_use]
    pub const fn kind(self) -> AzureErrorKind {
        self.kind
    }

    pub(crate) const fn configuration() -> Self {
        Self {
            kind: AzureErrorKind::Configuration,
        }
    }

    pub(crate) const fn unavailable() -> Self {
        Self {
            kind: AzureErrorKind::Unavailable,
        }
    }

    pub(crate) const fn unauthenticated() -> Self {
        Self {
            kind: AzureErrorKind::Unauthenticated,
        }
    }

    pub(crate) const fn malformed() -> Self {
        Self {
            kind: AzureErrorKind::Malformed,
        }
    }

    pub(crate) const fn from_azure(error: AzureError) -> Self {
        Self { kind: error.kind() }
    }

    pub(crate) const fn into_azure(self) -> AzureError {
        AzureError::of(self.kind)
    }
}

impl fmt::Display for GitHubError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("github adapter call failed")
    }
}

impl Error for GitHubError {}
