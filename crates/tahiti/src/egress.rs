//! Registering each lease's egress grant with the egress proxy (ADR-059).
//!
//! The proxy runs in this process. The service registers a lease's grant
//! before delivering the bundle that holds its certificate, replaces it on
//! every renewal, and revokes it when the lease ends. The proxy also checks
//! the lease itself on every request, so a grant stops working the moment its
//! lease does, even before it is revoked.

use std::{fmt, net::SocketAddr, sync::Arc};

use tahiti_egress::EgressProxy;
use tahiti_guest_channel::EgressGrant;

/// The proxy refused a grant; the bundle that holds its certificate is not
/// delivered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressRegistrationError;

impl fmt::Display for EgressRegistrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the egress grant was not registered")
    }
}

impl std::error::Error for EgressRegistrationError {}

/// Where the service registers and revokes egress grants.
pub trait EgressGrants: Send + Sync {
    /// Admits `grant`, replacing an earlier grant for the same lease.
    ///
    /// # Errors
    ///
    /// [`EgressRegistrationError`] when the grant was not admitted.
    fn register(&self, grant: EgressGrant) -> Result<(), EgressRegistrationError>;

    /// Withdraws the grant named `name`, if there is one.
    fn revoke(&self, name: &str);
}

impl EgressGrants for EgressProxy {
    fn register(&self, grant: EgressGrant) -> Result<(), EgressRegistrationError> {
        Self::register(self, grant).map_err(|_error| EgressRegistrationError)
    }

    fn revoke(&self, name: &str) {
        Self::revoke(self, name);
    }
}

/// The proxy the service registers grants with, and the address guests reach
/// it at.
#[derive(Clone)]
pub(crate) struct EgressAttachment {
    pub grants: Arc<dyn EgressGrants>,
    pub proxy: SocketAddr,
}
