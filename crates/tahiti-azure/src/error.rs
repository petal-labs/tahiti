use std::{error::Error, fmt};

/// Why an Azure call failed. Every kind is safe to log: none carries a
/// token, a response body, or a header value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AzureErrorKind {
    /// The adapter configuration is invalid; nothing was sent.
    Configuration,
    /// The service could not be reached, or answered with a failure that a
    /// later attempt may not repeat.
    Unavailable,
    /// The service refused the credential, or no token could be obtained.
    Unauthenticated,
    /// The answer broke the protocol: a missing or invalid header, or an
    /// unparseable token response.
    Malformed,
    /// The answer was larger than the caller's bound.
    TooLarge,
    /// The call did not finish before its deadline. The request may have
    /// reached the service.
    Timeout,
    /// The connection failed after the request was handed to it: the
    /// service may have acted on it, and its outcome is unknown.
    Interrupted,
}

impl AzureErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Configuration => "azure adapter configuration is invalid",
            Self::Unavailable => "azure service is unavailable",
            Self::Unauthenticated => "azure service refused the credential",
            Self::Malformed => "azure service answered with a malformed response",
            Self::TooLarge => "azure service answer exceeds its bound",
            Self::Timeout => "azure service call timed out",
            Self::Interrupted => "azure service call was interrupted; its outcome is unknown",
        }
    }
}

/// A sanitized Azure adapter error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AzureError {
    kind: AzureErrorKind,
}

impl AzureError {
    #[must_use]
    pub const fn of(kind: AzureErrorKind) -> Self {
        Self { kind }
    }

    #[must_use]
    pub const fn kind(self) -> AzureErrorKind {
        self.kind
    }

    pub(crate) const fn configuration() -> Self {
        Self::of(AzureErrorKind::Configuration)
    }

    pub(crate) const fn unavailable() -> Self {
        Self::of(AzureErrorKind::Unavailable)
    }

    pub(crate) const fn malformed() -> Self {
        Self::of(AzureErrorKind::Malformed)
    }
}

impl fmt::Display for AzureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.kind.message())
    }
}

impl Error for AzureError {}
