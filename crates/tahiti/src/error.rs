use std::{error::Error, fmt};

use http::StatusCode;
use tahiti_protocol::{ErrorCode, ErrorEnvelope, PROTOCOL_MINOR, ProtocolVersion};

/// The first minor that knows the `unconfirmed` code.
const UNCONFIRMED_MINOR: u16 = 8;

/// Why the service refused a request. Each kind has one HTTP status, one
/// stable protocol code, and one fixed message: nothing from the request,
/// the identity, or the cause ever reaches the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceErrorKind {
    InvalidRequest,
    UntrustedIdentity,
    MessageTooLarge,
    IncompatibleVersion,
    MissingCredential,
    InvalidIdentity,
    ExpiredIdentity,
    Forbidden,
    StaleLease,
    LeaseConflict,
    /// An operator named a sandbox that is live, or whose cleanup still has
    /// retries left (#145).
    SandboxLive,
    /// The sandbox resource still runs, under another UID than the one the
    /// operator confirmed.
    ResourceUnconfirmed,
    /// The workspace has no volume with the resource UID named (#189).
    VolumeUnconfirmed,
    /// A compute holds the volume.
    VolumeAttached,
    /// The volume is not retired.
    VolumeNotRetired,
    /// The volume is being deleted or its disk is gone.
    VolumeUnrecoverable,
    /// The volume's record does not verify.
    VolumeUnverifiable,
    /// The profile ID is not the workspace's (#190).
    ProfileUnconfirmed,
    /// A browser session holds the profile.
    ProfileHeld,
    /// The browser profile is not deleted.
    ProfileNotDeleted,
    UnknownOperation,
    MethodNotAllowed,
    GuestUnavailable,
    /// A write failed after its content may have become visible (#77).
    Unconfirmed,
    Internal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceError {
    kind: ServiceErrorKind,
}

impl ServiceError {
    #[must_use]
    pub const fn new(kind: ServiceErrorKind) -> Self {
        Self { kind }
    }

    #[must_use]
    pub const fn kind(&self) -> ServiceErrorKind {
        self.kind
    }

    pub(crate) const fn invalid_request() -> Self {
        Self::new(ServiceErrorKind::InvalidRequest)
    }

    pub(crate) const fn internal() -> Self {
        Self::new(ServiceErrorKind::Internal)
    }

    pub(crate) const fn stale_lease() -> Self {
        Self::new(ServiceErrorKind::StaleLease)
    }

    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self.kind {
            ServiceErrorKind::InvalidRequest | ServiceErrorKind::UntrustedIdentity => {
                StatusCode::BAD_REQUEST
            }
            ServiceErrorKind::MessageTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ServiceErrorKind::IncompatibleVersion => StatusCode::UPGRADE_REQUIRED,
            ServiceErrorKind::MissingCredential
            | ServiceErrorKind::InvalidIdentity
            | ServiceErrorKind::ExpiredIdentity => StatusCode::UNAUTHORIZED,
            ServiceErrorKind::Forbidden => StatusCode::FORBIDDEN,
            ServiceErrorKind::StaleLease
            | ServiceErrorKind::LeaseConflict
            | ServiceErrorKind::SandboxLive
            | ServiceErrorKind::ResourceUnconfirmed
            | ServiceErrorKind::VolumeUnconfirmed
            | ServiceErrorKind::VolumeAttached
            | ServiceErrorKind::VolumeNotRetired
            | ServiceErrorKind::VolumeUnrecoverable
            | ServiceErrorKind::VolumeUnverifiable
            | ServiceErrorKind::ProfileUnconfirmed
            | ServiceErrorKind::ProfileHeld
            | ServiceErrorKind::ProfileNotDeleted => StatusCode::CONFLICT,
            ServiceErrorKind::UnknownOperation => StatusCode::NOT_FOUND,
            ServiceErrorKind::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            ServiceErrorKind::GuestUnavailable
            | ServiceErrorKind::Unconfirmed
            | ServiceErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self.kind {
            ServiceErrorKind::InvalidRequest
            | ServiceErrorKind::UnknownOperation
            | ServiceErrorKind::MethodNotAllowed => ErrorCode::InvalidRequest,
            ServiceErrorKind::UntrustedIdentity => ErrorCode::UntrustedIdentity,
            ServiceErrorKind::MessageTooLarge => ErrorCode::MessageTooLarge,
            ServiceErrorKind::IncompatibleVersion => ErrorCode::IncompatibleVersion,
            ServiceErrorKind::MissingCredential => ErrorCode::MissingCredential,
            ServiceErrorKind::InvalidIdentity => ErrorCode::InvalidIdentity,
            ServiceErrorKind::ExpiredIdentity => ErrorCode::ExpiredIdentity,
            ServiceErrorKind::Forbidden => ErrorCode::Forbidden,
            ServiceErrorKind::StaleLease => ErrorCode::StaleLease,
            ServiceErrorKind::LeaseConflict
            | ServiceErrorKind::SandboxLive
            | ServiceErrorKind::ResourceUnconfirmed
            | ServiceErrorKind::VolumeUnconfirmed
            | ServiceErrorKind::VolumeAttached
            | ServiceErrorKind::VolumeNotRetired
            | ServiceErrorKind::VolumeUnrecoverable
            | ServiceErrorKind::VolumeUnverifiable
            | ServiceErrorKind::ProfileUnconfirmed
            | ServiceErrorKind::ProfileHeld
            | ServiceErrorKind::ProfileNotDeleted => ErrorCode::LeaseConflict,
            ServiceErrorKind::Unconfirmed => ErrorCode::Unconfirmed,
            ServiceErrorKind::GuestUnavailable | ServiceErrorKind::Internal => ErrorCode::Internal,
        }
    }

    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self.kind {
            ServiceErrorKind::InvalidRequest => "request is invalid",
            ServiceErrorKind::UntrustedIdentity => {
                "request contains an untrusted identity assertion"
            }
            ServiceErrorKind::MessageTooLarge => "request exceeds the protocol size limit",
            ServiceErrorKind::IncompatibleVersion => "protocol version is unsupported",
            ServiceErrorKind::MissingCredential => "workload credential is required",
            ServiceErrorKind::InvalidIdentity => "workload identity is invalid",
            ServiceErrorKind::ExpiredIdentity => "workload identity is expired",
            ServiceErrorKind::Forbidden => "request is not authorized",
            ServiceErrorKind::StaleLease => "lease is no longer active",
            ServiceErrorKind::LeaseConflict => "sandbox already has an active lease",
            ServiceErrorKind::SandboxLive => "sandbox is live or its cleanup is still retrying",
            ServiceErrorKind::ResourceUnconfirmed => {
                "sandbox resource does not match the confirmed UID"
            }
            ServiceErrorKind::VolumeUnconfirmed => {
                "workspace volume does not match the confirmed UID"
            }
            ServiceErrorKind::VolumeAttached => "workspace volume is attached",
            ServiceErrorKind::VolumeNotRetired => "workspace volume is not retired",
            ServiceErrorKind::VolumeUnrecoverable => "workspace volume cannot be recovered",
            ServiceErrorKind::VolumeUnverifiable => "workspace volume record cannot be verified",
            ServiceErrorKind::ProfileUnconfirmed => {
                "browser profile does not match the confirmed ID"
            }
            ServiceErrorKind::ProfileHeld => "browser profile is in use",
            ServiceErrorKind::ProfileNotDeleted => "browser profile is not deleted",
            ServiceErrorKind::UnknownOperation => "operation is not published",
            ServiceErrorKind::MethodNotAllowed => "method is not allowed for this operation",
            ServiceErrorKind::GuestUnavailable => "sandbox guest is unavailable",
            ServiceErrorKind::Unconfirmed => {
                "written content may be visible but is not confirmed durable"
            }
            ServiceErrorKind::Internal => "service is unavailable",
        }
    }

    #[must_use]
    pub fn envelope(&self) -> ErrorEnvelope {
        self.envelope_for(PROTOCOL_MINOR)
    }

    /// The envelope for a caller that negotiated `minor`. A code newer than
    /// that minor is malformed to the caller, so it gets the closest code it
    /// knows instead.
    #[must_use]
    pub fn envelope_for(&self, minor: u16) -> ErrorEnvelope {
        let error = if self.kind == ServiceErrorKind::Unconfirmed && minor < UNCONFIRMED_MINOR {
            Self::internal()
        } else {
            *self
        };
        ErrorEnvelope {
            version: ProtocolVersion::current(),
            code: error.code(),
            message: error.message().to_owned(),
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl Error for ServiceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfirmed_is_a_server_failure_reported_only_from_protocol_one_eight() {
        let error = ServiceError::new(ServiceErrorKind::Unconfirmed);
        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.envelope_for(8).code, ErrorCode::Unconfirmed);
        // A 1.7 client treats an unknown code as malformed, so it gets the
        // closest stable code instead.
        let below = error.envelope_for(7);
        assert_eq!(below.code, ErrorCode::Internal);
        assert_eq!(below.message, ServiceError::internal().message());
    }
}
