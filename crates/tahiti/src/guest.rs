//! Delivering lease-bound guest credentials into a sandbox.
//!
//! When a sandbox is ready, the service issues a guest bundle for its lease
//! (ADR-012) and hands it to the runtime's [`GuestDelivery`], which returns
//! where that sandbox's guest helper listens. Exec and file operations reach
//! the guest only through an endpoint delivered this way, over mutual TLS
//! bound to the lease.

use std::{fmt, future::Future, net::SocketAddr, pin::Pin};

use tahiti_guest_channel::GuestBundle;
use tahiti_manager::LeaseTarget;

pub type DeliveryFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SocketAddr, DeliveryError>> + Send + 'a>>;

/// The runtime could not put a bundle into the sandbox's guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryError;

impl fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("guest credentials were not delivered")
    }
}

impl std::error::Error for DeliveryError {}

pub trait GuestDelivery: Send + Sync {
    /// Delivers `bundle` to the guest of `target`'s sandbox and returns the
    /// guest helper's address. A later call for the same lease rotates the
    /// guest's credentials, as after renewal.
    fn deliver<'a>(&'a self, target: &'a LeaseTarget, bundle: GuestBundle) -> DeliveryFuture<'a>;
}

/// The Kubernetes runtime today: no guest helper runs in the sandbox, so no
/// bundle can be delivered (release blocker B3, issue #79). Every delivery
/// fails, and exec and file operations refuse with `guest unavailable`
/// instead of reaching anything else.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGuestHelper;

impl GuestDelivery for NoGuestHelper {
    fn deliver<'a>(&'a self, _target: &'a LeaseTarget, _bundle: GuestBundle) -> DeliveryFuture<'a> {
        Box::pin(async { Err(DeliveryError) })
    }
}
