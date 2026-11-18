use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, ManagerError, StateStore};
use tahiti_protocol::Lease;

/// Trusted source of live sandbox leases for lease-bound browser operations.
pub trait BrowserLeaseVerifier: Send + Sync {
    /// Returns the caller's active lease for `target`.
    ///
    /// # Errors
    ///
    /// Rejects stale, foreign, or unknown leases and reports state uncertainty.
    fn active_lease(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<Lease, ManagerError>;
}

impl<S: StateStore, C: Clock> BrowserLeaseVerifier for LeaseManager<S, C> {
    fn active_lease(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<Lease, ManagerError> {
        Self::active_lease(self, authorization, target)
    }
}
