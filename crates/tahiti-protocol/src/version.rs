use serde::{Deserialize, Serialize};

use crate::{ProtocolError, Validate};

pub const PROTOCOL_MAJOR: u16 = 1;
pub const PROTOCOL_MINOR: u16 = 9;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    #[must_use]
    pub const fn current() -> Self {
        Self {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        }
    }
}

impl Validate for ProtocolVersion {
    fn validate(&self) -> Result<(), ProtocolError> {
        negotiate(*self).map(|_negotiated| ())
    }
}

/// Selects a compatible protocol version for a client request.
///
/// # Errors
///
/// Returns an incompatible-version error when the client's major differs.
pub fn negotiate(client: ProtocolVersion) -> Result<ProtocolVersion, ProtocolError> {
    if client.major != PROTOCOL_MAJOR {
        return Err(ProtocolError::incompatible_version());
    }
    Ok(ProtocolVersion {
        major: PROTOCOL_MAJOR,
        minor: lower_minor(client.minor, PROTOCOL_MINOR),
    })
}

fn lower_minor(client: u16, server: u16) -> u16 {
    client.min(server)
}
