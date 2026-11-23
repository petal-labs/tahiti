//! Delivering lease-bound guest credentials into a sandbox.
//!
//! Before a sandbox is created, the service issues a guest bundle for its
//! lease (ADR-012) and hands it to the runtime's [`GuestDelivery`], which
//! puts it where the sandbox's guest helper reads it (ADR-058). Once the
//! sandbox is ready, the runtime reports where the helper listens. Exec and
//! file operations reach the guest only at an address found this way, over
//! mutual TLS bound to the lease.

use std::{fmt, future::Future, net::SocketAddr, pin::Pin};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::{CancellationToken, ReconcileTarget};
use tahiti_driver_k8s::KubernetesSandboxDriver;
use tahiti_guest_channel::GuestBundle;
use tahiti_manager::LeaseTarget;

pub type DeliveryFuture<'a, T = ()> =
    Pin<Box<dyn Future<Output = Result<T, DeliveryError>> + Send + 'a>>;

/// The runtime could not deliver, locate, or withdraw a sandbox's guest
/// credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryError;

impl fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("guest credentials were not delivered")
    }
}

impl std::error::Error for DeliveryError {}

pub trait GuestDelivery: Send + Sync {
    /// Puts `bundle` where the guest of `target`'s sandbox reads it. The
    /// service calls it before the sandbox is created, and again for the
    /// same lease to rotate the guest's credentials, as after renewal.
    fn deliver<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
        bundle: GuestBundle,
    ) -> DeliveryFuture<'a>;

    /// The address of the guest helper in `target`'s ready sandbox.
    fn locate<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
    ) -> DeliveryFuture<'a, SocketAddr>;

    /// Removes an ended lease's credentials once its sandbox is reaped. A
    /// lease with nothing left to remove succeeds.
    fn withdraw<'a>(&'a self, target: &'a ReconcileTarget) -> DeliveryFuture<'a>;
}

/// A runtime whose sandboxes run no guest helper: there is nowhere to put a
/// bundle and no guest to find, so exec and file operations refuse with
/// `guest unavailable` instead of reaching anything else.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGuestHelper;

impl GuestDelivery for NoGuestHelper {
    fn deliver<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        _target: &'a LeaseTarget,
        _bundle: GuestBundle,
    ) -> DeliveryFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn locate<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        _target: &'a LeaseTarget,
    ) -> DeliveryFuture<'a, SocketAddr> {
        Box::pin(async { Err(DeliveryError) })
    }

    fn withdraw<'a>(&'a self, _target: &'a ReconcileTarget) -> DeliveryFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// Each leased sandbox's bundle is one Secret its pod mounts, and its guest
/// listens at the pod address the Sandbox reports (ADR-058).
impl GuestDelivery for KubernetesSandboxDriver {
    fn deliver<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
        bundle: GuestBundle,
    ) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let encoded = bundle.to_json().map_err(|_error| DeliveryError)?;
            self.deliver_guest_credentials(
                authorization,
                target.lease_id(),
                target.sandbox_id(),
                &encoded,
                bundle
                    .egress_interception_authority_pem()
                    .map(str::as_bytes),
                &CancellationToken::new(),
            )
            .await
            .map_err(|_error| DeliveryError)
        })
    }

    fn locate<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
    ) -> DeliveryFuture<'a, SocketAddr> {
        Box::pin(async move {
            self.guest_address(
                authorization,
                target.lease_id(),
                target.sandbox_id(),
                &CancellationToken::new(),
            )
            .await
            .map_err(|_error| DeliveryError)
        })
    }

    fn withdraw<'a>(&'a self, target: &'a ReconcileTarget) -> DeliveryFuture<'a> {
        Box::pin(async move {
            self.withdraw_guest_bundle(target, &CancellationToken::new())
                .await
                .map_err(|_error| DeliveryError)
        })
    }
}
