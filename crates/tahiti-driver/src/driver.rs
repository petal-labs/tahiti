use std::{future::Future, pin::Pin};

use tahiti_auth::AuthorizationContext;
use tahiti_protocol::{SandboxSpec, SandboxStatus};

use crate::{CancellationToken, DriverError, SandboxTarget};

pub type DriverResult = Result<SandboxStatus, DriverError>;
pub type DriverFuture<'a> = Pin<Box<dyn Future<Output = DriverResult> + Send + 'a>>;

pub trait SandboxDriver: Send + Sync {
    fn create<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a>;

    fn status<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a>;

    fn destroy<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a>;
}
