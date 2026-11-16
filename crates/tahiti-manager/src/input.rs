use std::fmt;

use tahiti_protocol::{Lease, ProtocolVersion, Validate};

use crate::ManagerError;

pub const MAX_LEASE_DURATION_MS: u64 = 86_400_000;

#[derive(Clone, Eq, PartialEq)]
pub struct LeaseRequest {
    lease_id: String,
    sandbox_id: String,
    duration_ms: u64,
}

impl LeaseRequest {
    /// Validates a request to acquire an exclusive sandbox lease.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for malformed identifiers or duration.
    pub fn new(lease_id: &str, sandbox_id: &str, duration_ms: u64) -> Result<Self, ManagerError> {
        validate_identifiers(lease_id, sandbox_id)?;
        validate_duration(duration_ms)?;
        Ok(Self {
            lease_id: lease_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            duration_ms,
        })
    }

    pub(crate) fn lease_id(&self) -> &str {
        &self.lease_id
    }
    pub(crate) fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
    pub(crate) const fn duration_ms(&self) -> u64 {
        self.duration_ms
    }
}

impl fmt::Debug for LeaseRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LeaseRequest { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct LeaseTarget {
    lease_id: String,
    sandbox_id: String,
}

impl LeaseTarget {
    /// Validates a lease-bound sandbox target.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for malformed identifiers.
    pub fn new(lease_id: &str, sandbox_id: &str) -> Result<Self, ManagerError> {
        validate_identifiers(lease_id, sandbox_id)?;
        Ok(Self {
            lease_id: lease_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
        })
    }

    pub(crate) fn lease_id(&self) -> &str {
        &self.lease_id
    }
    pub(crate) fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
}

impl fmt::Debug for LeaseTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LeaseTarget { redacted: true }")
    }
}

pub(crate) fn validate_duration(duration_ms: u64) -> Result<(), ManagerError> {
    if !(1..=MAX_LEASE_DURATION_MS).contains(&duration_ms) {
        return Err(ManagerError::invalid_request());
    }
    Ok(())
}

pub(crate) fn validate_identifiers(lease_id: &str, sandbox_id: &str) -> Result<(), ManagerError> {
    Lease {
        version: ProtocolVersion::current(),
        lease_id: lease_id.to_owned(),
        sandbox_id: sandbox_id.to_owned(),
        expires_at_unix_ms: 1,
    }
    .validate()
    .map_err(|_error| ManagerError::invalid_request())
}
