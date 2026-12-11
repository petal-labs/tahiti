use std::{error::Error, fmt};

use tahiti_protocol::ErrorCode;

/// Stable failure classes, shared with the Go client by name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorKind {
    /// The request failed local validation and was never sent.
    InvalidRequest,
    /// The connection, TLS handshake, or HTTP exchange failed.
    Transport,
    /// The call did not finish within the client's deadline.
    Timeout,
    /// The server speaks another protocol major version.
    IncompatibleVersion,
    /// The response broke the contract: status, headers, or body.
    MalformedResponse,
    /// The response body exceeded the protocol message limit.
    ResponseTooLarge,
    /// The server refused the request with a stable error envelope.
    Server,
}

impl ClientErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Transport => "transport",
            Self::Timeout => "timeout",
            Self::IncompatibleVersion => "incompatible_version",
            Self::MalformedResponse => "malformed_response",
            Self::ResponseTooLarge => "response_too_large",
            Self::Server => "server",
        }
    }
}

/// A client failure. It carries only its kind and, for server refusals, the
/// HTTP status and stable error code; never request or response content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientError {
    kind: ClientErrorKind,
    status: Option<u16>,
    code: Option<ErrorCode>,
}

impl ClientError {
    /// A request that fails local validation, for callers that build
    /// requests from untrusted input before calling the client.
    #[must_use]
    pub const fn invalid_request() -> Self {
        Self::of(ClientErrorKind::InvalidRequest)
    }

    pub(crate) const fn of(kind: ClientErrorKind) -> Self {
        Self {
            kind,
            status: None,
            code: None,
        }
    }

    pub(crate) const fn server(status: u16, code: ErrorCode) -> Self {
        Self {
            kind: ClientErrorKind::Server,
            status: Some(status),
            code: Some(code),
        }
    }

    #[must_use]
    pub const fn kind(&self) -> ClientErrorKind {
        self.kind
    }

    /// The HTTP status of a server refusal.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// The stable error code of a server refusal.
    #[must_use]
    pub const fn code(&self) -> Option<ErrorCode> {
        self.code
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.kind, self.status) {
            (ClientErrorKind::Server, Some(status)) => {
                write!(formatter, "server refused the request with status {status}")
            }
            (kind, _) => formatter.write_str(kind.as_str()),
        }
    }
}

impl Error for ClientError {}
