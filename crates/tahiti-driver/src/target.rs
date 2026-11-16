use tahiti_protocol::{ProtocolVersion, SandboxState, SandboxStatus, Validate, negotiate};

use crate::DriverError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxTarget {
    version: ProtocolVersion,
    sandbox_id: String,
}

impl SandboxTarget {
    /// Creates a validated, versioned lifecycle target.
    ///
    /// # Errors
    ///
    /// Returns a sanitized invalid-request error for an incompatible version or
    /// malformed sandbox identifier.
    pub fn new(version: ProtocolVersion, sandbox_id: String) -> Result<Self, DriverError> {
        let candidate = SandboxStatus {
            version,
            sandbox_id,
            state: SandboxState::Pending,
        };
        candidate
            .validate()
            .map_err(|_error| DriverError::invalid_request())?;
        Ok(Self {
            version: negotiate(candidate.version)
                .map_err(|_error| DriverError::invalid_request())?,
            sandbox_id: candidate.sandbox_id,
        })
    }

    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
}
