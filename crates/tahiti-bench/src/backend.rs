use tahiti_auth::IdentityBinding;
use tahiti_driver::{CancellationToken, DriverErrorCode, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{KubernetesSandboxDriver, RuntimeProfile};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};
use tokio::runtime::Runtime;

use crate::{BenchError, BenchErrorCode};

/// Sandbox lifecycle as the benchmark uses it.
pub trait Backend {
    /// The runtime profile every sandbox of this backend runs under.
    fn profile(&self) -> RuntimeProfile;

    /// Creates a sandbox running `image`.
    ///
    /// # Errors
    ///
    /// Returns `runtime_unavailable` when the profile's runtime is not
    /// verified, or another stable code.
    fn create(&self, sandbox: &str, image: &str) -> Result<(), BenchError>;

    /// # Errors
    ///
    /// Returns a stable code when the state cannot be read.
    fn state(&self, sandbox: &str) -> Result<SandboxState, BenchError>;

    /// # Errors
    ///
    /// Returns a stable code when deletion fails.
    fn destroy(&self, sandbox: &str) -> Result<(), BenchError>;
}

/// The production Kubernetes driver: its runtime preflight, hardened
/// manifest, isolation policy, and resource limits apply to every sandbox
/// the benchmark creates.
pub struct DriverBackend {
    driver: KubernetesSandboxDriver,
    runtime: Runtime,
    identity: IdentityBinding,
}

impl DriverBackend {
    /// # Errors
    ///
    /// Returns `invalid_config` if the benchmark identity is rejected.
    pub fn new(driver: KubernetesSandboxDriver, runtime: Runtime) -> Result<Self, BenchError> {
        let identity = IdentityBinding::new(
            "spiffe://tahiti.bench/workload/benchmark",
            "tenant-bench",
            "workspace-bench",
            "run-bench",
        )
        .map_err(|_error| BenchError::new(BenchErrorCode::InvalidConfig))?;
        Ok(Self {
            driver,
            runtime,
            identity,
        })
    }

    fn target(sandbox: &str) -> Result<SandboxTarget, BenchError> {
        SandboxTarget::new(ProtocolVersion::current(), sandbox.to_owned())
            .map_err(|_error| BenchError::new(BenchErrorCode::InvalidConfig))
    }
}

fn map(code: DriverErrorCode) -> BenchError {
    BenchError::new(match code {
        DriverErrorCode::RuntimeUnavailable => BenchErrorCode::RuntimeUnavailable,
        DriverErrorCode::NotFound => BenchErrorCode::SandboxNotFound,
        DriverErrorCode::InvalidRequest => BenchErrorCode::InvalidConfig,
        _ => BenchErrorCode::ClusterUnavailable,
    })
}

impl Backend for DriverBackend {
    fn profile(&self) -> RuntimeProfile {
        self.driver.runtime_profile()
    }

    fn create(&self, sandbox: &str, image: &str) -> Result<(), BenchError> {
        let spec = SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: sandbox.to_owned(),
            image: image.to_owned(),
            scopes: Vec::new(),
        };
        self.runtime
            .block_on(
                self.driver
                    .create(self.identity.context(), &spec, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| map(error.code()))
    }

    fn state(&self, sandbox: &str) -> Result<SandboxState, BenchError> {
        let target = Self::target(sandbox)?;
        self.runtime
            .block_on(self.driver.status(
                self.identity.context(),
                &target,
                &CancellationToken::new(),
            ))
            .map(|status| status.state)
            .map_err(|error| map(error.code()))
    }

    fn destroy(&self, sandbox: &str) -> Result<(), BenchError> {
        let target = Self::target(sandbox)?;
        self.runtime
            .block_on(self.driver.destroy(
                self.identity.context(),
                &target,
                &CancellationToken::new(),
            ))
            .map(|_status| ())
            .map_err(|error| map(error.code()))
    }
}
