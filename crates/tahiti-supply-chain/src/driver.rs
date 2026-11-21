use std::{fmt, future::Future, pin::Pin, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::{
    CancellationToken, DriverError, DriverFuture, LeasedSandboxDriver, SandboxDriver,
    SandboxTarget, WorkspaceMount,
};
use tahiti_manager::Clock;
use tahiti_protocol::SandboxSpec;

use crate::{AdmissionError, AdmissionErrorCode, ImageAdmission, ImageReference};

/// A future resolving to an image's attestation envelopes, or to `Err` when
/// they cannot be fetched.
pub type AttestationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<Vec<u8>>, ()>> + Send + 'a>>;

/// Fetches the DSSE attestation envelopes stored for an image digest, such as
/// OCI referrers in its registry. A source never decides trust: admission
/// verifies whatever it returns.
pub trait AttestationSource: Send + Sync {
    fn attestations<'a>(
        &'a self,
        reference: &'a ImageReference,
        cancellation: &'a CancellationToken,
    ) -> AttestationFuture<'a>;
}

/// Wraps a sandbox driver so no sandbox starts from an image that fails
/// admission. Status and destroy pass through unchanged: revoking an image
/// must never prevent stopping or cleaning up its sandboxes.
pub struct AdmittedSandboxDriver<D, C> {
    inner: D,
    admission: Arc<ImageAdmission<C>>,
    source: Arc<dyn AttestationSource>,
}

impl<D, C: Clock> AdmittedSandboxDriver<D, C> {
    #[must_use]
    pub fn new<S: AttestationSource + 'static>(
        inner: D,
        admission: Arc<ImageAdmission<C>>,
        source: Arc<S>,
    ) -> Self {
        Self {
            inner,
            admission,
            source,
        }
    }

    /// Returns the wrapped driver.
    #[must_use]
    pub const fn inner(&self) -> &D {
        &self.inner
    }

    /// Admits `spec.image`, fetching its attestations first. Cancellation is
    /// checked before the fetch and before the driver acts.
    async fn admit(
        &self,
        spec: &SandboxSpec,
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        if cancellation.is_cancelled() {
            return Err(DriverError::cancelled());
        }
        let reference = match ImageReference::parse(&spec.image) {
            Ok(reference) => reference,
            // Recorded and rejected without fetching anything.
            Err(_error) => {
                return self
                    .admission
                    .admit(&spec.image, &[])
                    .map(drop)
                    .map_err(driver_error);
            }
        };
        let fetched = self.source.attestations(&reference, cancellation).await;
        if cancellation.is_cancelled() {
            return Err(DriverError::cancelled());
        }
        let Ok(attestations) = fetched else {
            return Err(driver_error(self.admission.unavailable(&reference)));
        };
        self.admission
            .admit(&spec.image, &attestations)
            .map(drop)
            .map_err(driver_error)
    }
}

/// An audit or internal failure is the platform's, not the image's.
fn driver_error(error: AdmissionError) -> DriverError {
    match error.code() {
        AdmissionErrorCode::AuditUnavailable | AdmissionErrorCode::Internal => {
            DriverError::internal()
        }
        _ => DriverError::image_rejected(),
    }
}

impl<D: SandboxDriver, C: Clock> SandboxDriver for AdmittedSandboxDriver<D, C> {
    fn create<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.admit(spec, cancellation).await?;
            self.inner.create(authorization, spec, cancellation).await
        })
    }

    fn status<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        self.inner.status(authorization, target, cancellation)
    }

    fn destroy<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        self.inner.destroy(authorization, target, cancellation)
    }
}

impl<D: LeasedSandboxDriver, C: Clock> LeasedSandboxDriver for AdmittedSandboxDriver<D, C> {
    fn create_leased<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.admit(spec, cancellation).await?;
            self.inner
                .create_leased(authorization, spec, lease_id, cancellation)
                .await
        })
    }

    fn create_leased_with_workspace<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        workspace: &'a WorkspaceMount,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.admit(spec, cancellation).await?;
            self.inner
                .create_leased_with_workspace(
                    authorization,
                    spec,
                    lease_id,
                    workspace,
                    cancellation,
                )
                .await
        })
    }
}

impl<D, C> fmt::Debug for AdmittedSandboxDriver<D, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdmittedSandboxDriver { redacted: true }")
    }
}
