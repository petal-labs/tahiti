use std::fmt;

use tahiti_protocol::{Lease, ProtocolVersion, SandboxSpec, Validate};

use crate::ManagerError;

pub const MAX_LEASE_DURATION_MS: u64 = 86_400_000;
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

#[derive(Clone, Eq, PartialEq)]
pub struct IdempotentAcquireRequest {
    idempotency_key: String,
    lease: LeaseRequest,
    spec: SandboxSpec,
}

impl IdempotentAcquireRequest {
    /// Validates an idempotent sandbox acquisition request.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for malformed keys, specs, leases, or limits.
    pub fn new(
        idempotency_key: &str,
        lease_id: &str,
        spec: SandboxSpec,
        duration_ms: u64,
    ) -> Result<Self, ManagerError> {
        validate_idempotency_key(idempotency_key)?;
        spec.validate()
            .map_err(|_error| ManagerError::invalid_request())?;
        let lease = LeaseRequest::new(lease_id, &spec.sandbox_id, duration_ms)?;
        Ok(Self {
            idempotency_key: idempotency_key.to_owned(),
            lease,
            spec,
        })
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        self.lease.lease_id()
    }

    pub(crate) fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    pub(crate) const fn lease(&self) -> &LeaseRequest {
        &self.lease
    }

    pub(crate) const fn spec(&self) -> &SandboxSpec {
        &self.spec
    }
}

impl fmt::Debug for IdempotentAcquireRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdempotentAcquireRequest { redacted: true }")
    }
}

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

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
}

impl fmt::Debug for LeaseTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LeaseTarget { redacted: true }")
    }
}

/// An operator's request to finish a cleanup that exhausted its retries:
/// one tenant's sandbox, under one lease, and the UID of the resource the
/// operator confirmed in the cluster, if it still runs.
#[derive(Clone, Eq, PartialEq)]
pub struct ExhaustedCleanup {
    tenant: String,
    workspace: String,
    sandbox_id: String,
    lease_id: String,
    resource_uid: Option<String>,
}

impl ExhaustedCleanup {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for a malformed identifier or UID.
    pub fn new(
        tenant: &str,
        workspace: &str,
        sandbox_id: &str,
        lease_id: &str,
        resource_uid: Option<&str>,
    ) -> Result<Self, ManagerError> {
        for value in [tenant, workspace] {
            tahiti_protocol::validate_identifier(value)
                .map_err(|_error| ManagerError::invalid_request())?;
        }
        validate_identifiers(lease_id, sandbox_id)?;
        if let Some(uid) = resource_uid {
            tahiti_driver::ReconcileObservation::new(uid)
                .map_err(|_error| ManagerError::invalid_request())?;
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            lease_id: lease_id.to_owned(),
            resource_uid: resource_uid.map(str::to_owned),
        })
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub fn resource_uid(&self) -> Option<&str> {
        self.resource_uid.as_deref()
    }
}

impl fmt::Debug for ExhaustedCleanup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExhaustedCleanup { redacted: true }")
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

pub(crate) fn validate_idempotency_key(value: &str) -> Result<(), ManagerError> {
    let valid_length = !value.is_empty() && value.len() <= MAX_IDEMPOTENCY_KEY_BYTES;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    if !valid_length || !valid_chars {
        return Err(ManagerError::invalid_request());
    }
    Ok(())
}
