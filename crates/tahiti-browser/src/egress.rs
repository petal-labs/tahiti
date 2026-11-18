use std::{error::Error, fmt, net::SocketAddr, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_guest_channel::EgressIdentity;
use tahiti_manager::LeaseTarget;

/// Sanitized failure to obtain a lease-bound egress route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressRouteError;

impl fmt::Display for EgressRouteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser egress route is unavailable")
    }
}

impl Error for EgressRouteError {}

/// The lease-bound egress identity a browser session uses, and where the
/// egress proxy listens. The identity's key never leaves the broker.
#[derive(Clone)]
pub struct BrowserEgressRoute {
    pub(crate) proxy: SocketAddr,
    pub(crate) identity: Arc<EgressIdentity>,
    pub(crate) expires_at_unix_ms: u64,
}

impl BrowserEgressRoute {
    /// Wraps an identity the manager issued and registered for one lease.
    ///
    /// # Errors
    ///
    /// Rejects an unspecified proxy address or a zero expiry.
    pub fn new(
        proxy: SocketAddr,
        identity: EgressIdentity,
        expires_at_unix_ms: u64,
    ) -> Result<Self, EgressRouteError> {
        if proxy.ip().is_unspecified() || proxy.port() == 0 || expires_at_unix_ms == 0 {
            return Err(EgressRouteError);
        }
        Ok(Self {
            proxy,
            identity: Arc::new(identity),
            expires_at_unix_ms,
        })
    }
}

impl fmt::Debug for BrowserEgressRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserEgressRoute { redacted: true }")
    }
}

/// Trusted manager-side source of egress identities for browser sessions.
///
/// Implementations issue the lease's egress identity and register its grant
/// with the egress proxy, exactly as for a guest (ADR-019).
pub trait BrowserEgressProvider: Send + Sync {
    /// Returns an egress route for the caller's active lease.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when no route can be issued.
    fn route(
        &self,
        authorization: &AuthorizationContext,
        lease: &LeaseTarget,
    ) -> Result<BrowserEgressRoute, EgressRouteError>;
}
