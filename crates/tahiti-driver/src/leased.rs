use std::fmt;

use tahiti_auth::AuthorizationContext;
use tahiti_protocol::SandboxSpec;

use crate::{CancellationToken, DriverError, DriverFuture};

/// The persistent workspace volume a sandbox mounts at `/workspace`: the
/// name of a persistent volume claim in the sandbox's namespace, which the
/// control plane has already attached to the sandbox's lease (ADR-057).
///
/// It is built only by the control plane, from a trusted volume target,
/// never from a workload request.
#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceMount {
    claim: String,
}

impl WorkspaceMount {
    /// # Errors
    ///
    /// Returns `InvalidRequest` unless `claim` is a DNS label: 1 to 63
    /// lowercase letters, digits, and inner hyphens.
    pub fn new(claim: &str) -> Result<Self, DriverError> {
        let bytes = claim.as_bytes();
        let label = (1..=63).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
        if !label {
            return Err(DriverError::invalid_request());
        }
        Ok(Self {
            claim: claim.to_owned(),
        })
    }

    #[must_use]
    pub fn claim(&self) -> &str {
        &self.claim
    }
}

impl fmt::Debug for WorkspaceMount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceMount { redacted: true }")
    }
}

pub trait LeasedSandboxDriver: Send + Sync {
    fn create_leased<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a>;

    /// Creates the leased sandbox with `workspace` mounted at `/workspace`
    /// instead of an ephemeral directory. A driver that cannot mount a
    /// workspace refuses, so a sandbox never silently runs without the
    /// persistence its caller asked for.
    fn create_leased_with_workspace<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        _spec: &'a SandboxSpec,
        _lease_id: &'a str,
        _workspace: &'a WorkspaceMount,
        _cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async { Err(DriverError::invalid_request()) })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use tahiti_auth::IdentityBinding;
    use tahiti_protocol::{ProtocolVersion, SandboxSpec};

    use super::*;
    use crate::DriverErrorCode;

    struct WithoutWorkspaces;

    impl LeasedSandboxDriver for WithoutWorkspaces {
        fn create_leased<'a>(
            &'a self,
            _authorization: &'a AuthorizationContext,
            _spec: &'a SandboxSpec,
            _lease_id: &'a str,
            _cancellation: &'a CancellationToken,
        ) -> DriverFuture<'a> {
            Box::pin(async { Err(DriverError::internal()) })
        }
    }

    #[test]
    fn a_driver_without_workspace_mounts_refuses_one() {
        let authorization = IdentityBinding::new(
            "spiffe://tahiti.test/workload/unit",
            "tenant-a",
            "workspace-a",
            "run-a",
        )
        .expect("binding")
        .context()
        .clone();
        let spec = SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: "sandbox-1".to_owned(),
            image: "registry.test/workload@sha256:111".to_owned(),
            scopes: Vec::new(),
        };
        let workspace = WorkspaceMount::new("tahiti-ws-1").expect("mount");
        let cancellation = CancellationToken::new();
        let mut future = pin!(WithoutWorkspaces.create_leased_with_workspace(
            &authorization,
            &spec,
            "lease-1",
            &workspace,
            &cancellation,
        ));
        let Poll::Ready(result) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the default refuses at once");
        };
        assert_eq!(
            result.expect_err("refused").code(),
            DriverErrorCode::InvalidRequest
        );
    }
}
