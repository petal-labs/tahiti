use std::{fmt, future::Future, pin::Pin};

use tahiti_protocol::{Lease, ProtocolVersion, SandboxState, SandboxStatus, Validate, negotiate};

use crate::{CancellationToken, DriverError};

pub type ReconcileFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;

pub trait ReconcileDriver: Send + Sync {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>>;

    fn reap<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        observation: &'a ReconcileObservation,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()>;
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReconcileTarget {
    version: ProtocolVersion,
    tenant: String,
    workspace: String,
    run: String,
    lease_id: String,
    sandbox_id: String,
}

impl ReconcileTarget {
    /// Creates a validated cleanup target from trusted manager state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when any identity or protocol value is invalid.
    pub fn new(
        version: ProtocolVersion,
        tenant: &str,
        workspace: &str,
        run: &str,
        lease_id: &str,
        sandbox_id: &str,
    ) -> Result<Self, DriverError> {
        let version = negotiate(version).map_err(|_error| DriverError::invalid_request())?;
        validate_identifier(tenant)?;
        validate_identifier(workspace)?;
        validate_identifier(run)?;
        Lease {
            version,
            lease_id: lease_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            expires_at_unix_ms: 1,
        }
        .validate()
        .map_err(|_error| DriverError::invalid_request())?;
        Ok(Self {
            version,
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            run: run.to_owned(),
            lease_id: lease_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
        })
    }

    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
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
    pub fn run(&self) -> &str {
        &self.run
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

impl fmt::Debug for ReconcileTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReconcileTarget { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReconcileObservation {
    resource_uid: String,
}

impl ReconcileObservation {
    /// Creates a bounded immutable-resource observation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for malformed resource UIDs.
    pub fn new(resource_uid: &str) -> Result<Self, DriverError> {
        let valid_length = !resource_uid.is_empty() && resource_uid.len() <= 128;
        let valid_chars = resource_uid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
        if !valid_length || !valid_chars {
            return Err(DriverError::invalid_request());
        }
        Ok(Self {
            resource_uid: resource_uid.to_owned(),
        })
    }

    #[must_use]
    pub fn resource_uid(&self) -> &str {
        &self.resource_uid
    }
}

impl fmt::Debug for ReconcileObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReconcileObservation { redacted: true }")
    }
}

fn validate_identifier(value: &str) -> Result<(), DriverError> {
    SandboxStatus {
        version: ProtocolVersion::current(),
        sandbox_id: value.to_owned(),
        state: SandboxState::Pending,
    }
    .validate()
    .map_err(|_error| DriverError::invalid_request())
}

#[cfg(test)]
mod tests {
    use tahiti_protocol::ProtocolVersion;

    use super::{ReconcileObservation, ReconcileTarget};

    #[test]
    fn reconciliation_inputs_are_bounded_validated_and_redacted() {
        let target = ReconcileTarget::new(
            ProtocolVersion::current(),
            "tenant-a",
            "workspace-a",
            "run-a",
            "lease-private",
            "sandbox-private",
        )
        .expect("valid target");
        assert_eq!(target.version(), ProtocolVersion::current());
        assert_eq!(format!("{target:?}"), "ReconcileTarget { redacted: true }");
        assert!(
            ReconcileTarget::new(
                ProtocolVersion::current(),
                "../tenant",
                "workspace-a",
                "run-a",
                "lease-1",
                "sandbox-1",
            )
            .is_err()
        );

        let observation = ReconcileObservation::new("uid-private").expect("valid observation");
        assert_eq!(
            format!("{observation:?}"),
            "ReconcileObservation { redacted: true }"
        );
        assert!(ReconcileObservation::new(&"a".repeat(129)).is_err());
        assert!(ReconcileObservation::new("private/uid").is_err());
    }
}
