use tahiti_auth::AuthorizationContext;
use tahiti_protocol::SandboxSpec;

use crate::{CancellationToken, DriverFuture};

pub trait LeasedSandboxDriver: Send + Sync {
    fn create_leased<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a>;
}
