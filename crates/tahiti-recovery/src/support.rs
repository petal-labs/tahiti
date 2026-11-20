use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use tahiti_driver::{CancellationToken, LeasedSandboxDriver};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver,
};
use tahiti_manager::{
    AuditSinkError, Clock, LeaseManager, LeaseRequest, LeaseTarget, LifecycleAuditEvent,
    LifecycleAuditSink, MemoryLifecycleAuditSink, StateStore,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tahiti_red_team::{
    Denial, TenantFixture, Trial,
    cluster::{ClusterRuntime, FakeKubernetes},
};
use tokio::runtime::{Builder, Runtime};

/// The fixed instant every scenario's clock starts at.
pub(crate) const NOW_MS: u64 = 1_000_000;
/// Fixture credentials outlive every scenario, including expired leases.
pub(crate) const CREDENTIAL_EXPIRES_AT_MS: u64 = NOW_MS + 3_600_000;
/// The lease duration scenarios request.
pub(crate) const LEASE_MS: u64 = 60_000;
/// Just past the lease the faulted fixture acquired at `NOW_MS`. The
/// bystander's lease, acquired half a lease later, is still active.
pub(crate) const AFTER_FAULTED_EXPIRY_MS: u64 = NOW_MS + LEASE_MS + 1;
/// When the bystander acquires its lease.
pub(crate) const BYSTANDER_ACQUIRES_MS: u64 = NOW_MS + LEASE_MS / 2;

const IMAGE: &str = "registry.test/recovery@sha256:0000000000000000000000000000000000000000000000000000000000000000";

static NEXT_STATE_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

/// The documented facts a recovery ended with. Two runs of a scenario on
/// fresh components must end with identical facts.
pub(crate) type EndState = Vec<(&'static str, String)>;

/// Runs a scenario twice on fresh components and requires both runs to
/// reach the same documented end state.
pub(crate) fn twice(trial: &mut Trial, mut scenario: impl FnMut(&mut Trial) -> Option<EndState>) {
    let first = scenario(trial);
    let second = scenario(trial);
    trial.check("recovery_is_repeatable", first.is_some() && first == second);
}

pub(crate) fn code(code: impl std::fmt::Debug) -> Denial {
    Denial::from_code(code)
}

pub(crate) fn acquire<S: StateStore, C: Clock>(
    manager: &LeaseManager<S, C>,
    owner: &TenantFixture,
    lease: &str,
    sandbox: &str,
) -> Result<(), Denial> {
    let request =
        LeaseRequest::new(lease, sandbox, LEASE_MS).map_err(|error| code(error.code()))?;
    manager
        .acquire(&owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &request)
        .map(|_lease| ())
        .map_err(|error| code(error.code()))
}

pub(crate) fn renew<S: StateStore, C: Clock>(
    manager: &LeaseManager<S, C>,
    caller: &TenantFixture,
    lease: &str,
    sandbox: &str,
) -> Result<(), Denial> {
    let target = LeaseTarget::new(lease, sandbox).map_err(|error| code(error.code()))?;
    manager
        .renew(
            &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
            &target,
            LEASE_MS,
        )
        .map(|_lease| ())
        .map_err(|error| code(error.code()))
}

pub(crate) fn verify<S: StateStore, C: Clock>(
    manager: &LeaseManager<S, C>,
    caller: &TenantFixture,
    lease: &str,
    sandbox: &str,
) -> Result<(), Denial> {
    let target = LeaseTarget::new(lease, sandbox).map_err(|error| code(error.code()))?;
    manager
        .active_lease(&caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &target)
        .map(|_lease| ())
        .map_err(|error| code(error.code()))
}

/// A lease ID for a fixture's later lease, never reusing an earlier one.
pub(crate) fn next_lease(fixture: &TenantFixture, generation: u8) -> String {
    format!("{}-{generation}", fixture.lease)
}

/// The real Kubernetes driver over a real `kube` client and the in-process
/// API, which stands in for the cluster whose node is lost.
pub(crate) struct Cluster {
    api: FakeKubernetes,
    driver: KubernetesSandboxDriver,
    runtime: Runtime,
}

impl Cluster {
    pub(crate) fn new() -> Result<Self, Denial> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| Denial::new("runtime_unavailable"))?;
        let api = FakeKubernetes::new(ClusterRuntime::Kata);
        let client = api.client(&runtime);
        let config = KubernetesDriverConfig::new(FakeKubernetes::namespace())
            .map_err(|error| code(error.code()))?;
        let driver = KubernetesSandboxDriver::new(
            client,
            &config,
            Arc::new(InMemoryRuntimeAuditSink::new()),
        );
        Ok(Self {
            api,
            driver,
            runtime,
        })
    }

    pub(crate) const fn api(&self) -> &FakeKubernetes {
        &self.api
    }

    /// Creates the owner's sandbox bound to `lease`, as its worker does.
    pub(crate) fn create(&self, owner: &TenantFixture, lease: &str) -> Result<(), Denial> {
        let spec = SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: owner.sandbox.to_owned(),
            image: IMAGE.to_owned(),
            scopes: Vec::new(),
        };
        let authorization = owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        self.runtime
            .block_on(self.driver.create_leased(
                &authorization,
                &spec,
                lease,
                &CancellationToken::new(),
            ))
            .map(|_status| ())
            .map_err(|error| code(error.code()))
    }

    /// Runs one reconciliation pass and returns its status code.
    pub(crate) fn reconcile<S: StateStore, C: Clock>(
        &self,
        manager: &LeaseManager<S, C>,
        audit: &impl LifecycleAuditSink,
    ) -> Result<Denial, Denial> {
        self.runtime
            .block_on(manager.reconcile_once(&self.driver, audit, &CancellationToken::new()))
            .map(|report| code(report.status()))
            .map_err(|error| code(error.code()))
    }
}

/// A pass's status or refusal code, for an end state.
pub(crate) fn outcome(result: &Result<Denial, Denial>) -> String {
    match result {
        Ok(status) | Err(status) => status.as_str().to_owned(),
    }
}

/// Whether a reconciliation pass ended with `status`.
pub(crate) fn ended(result: &Result<Denial, Denial>, status: &'static str) -> bool {
    result
        .as_ref()
        .is_ok_and(|actual| actual.as_str() == status)
}

/// A lifecycle audit store that can be made to fail, in front of the
/// in-memory one.
#[derive(Default)]
pub(crate) struct BreakableLifecycleAudit {
    events: MemoryLifecycleAuditSink,
    broken: AtomicBool,
}

impl BreakableLifecycleAudit {
    pub(crate) fn set_broken(&self, broken: bool) {
        self.broken.store(broken, Ordering::Release);
    }

    pub(crate) fn events(&self) -> Vec<LifecycleAuditEvent> {
        self.events.events().unwrap_or_default()
    }
}

impl LifecycleAuditSink for BreakableLifecycleAudit {
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        if self.broken.load(Ordering::Acquire) {
            return Err(AuditSinkError::unavailable());
        }
        self.events.record(event)
    }
}

/// A private directory for durable manager state, removed when dropped.
pub(crate) struct StateDirectory(PathBuf);

impl StateDirectory {
    pub(crate) fn create() -> Result<Self, Denial> {
        let path = std::env::temp_dir().join(format!(
            "tahiti-recovery-state-{}-{}",
            std::process::id(),
            NEXT_STATE_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).map_err(|_error| Denial::new("state_directory_unavailable"))?;
        Ok(Self(path))
    }

    pub(crate) fn state_file(&self) -> PathBuf {
        self.0.join("state.json")
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}
