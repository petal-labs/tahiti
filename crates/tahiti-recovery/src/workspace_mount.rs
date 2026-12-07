//! `FAULT-STORAGE-003`: the workspace volume API fails while the service
//! starts, releases, and reconciles sandboxes that mount their workspace's
//! persistent volume (ADR-057).
//!
//! The service is the real `tahiti::Service`, over the real Kubernetes
//! driver and the real `AzureDiskVolumeBackend`, each on an in-process API.
//!
//! Documented end state:
//! - During the outage no sandbox starts in the faulted workspace.
//! - A released sandbox is still reaped, but its volume stays held by its
//!   ended lease, and the failed cleanup is kept for a retry.
//! - Another tenant neither sees the faulted lease nor attaches its volume.
//! - After recovery the retried cleanup releases the volume, and the next
//!   sandbox in the workspace mounts the same claim.

use std::{sync::Arc, time::Duration};

use tahiti::{
    IdentityPolicy, ManagedVolumes, MemoryControlAuditSink, NoGuestHelper, SandboxBackend, Service,
    ServiceParts, WorkspaceVolumes,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{KeyVersion, key_reference};
use tahiti_azure_disk::{
    AzureDiskConfig, AzureDiskVolumeBackend, DiskCatalog, RecordKey,
    testing::{ClusterFault, FakeCluster, Resource},
    workspace_claim,
};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver,
};
use tahiti_guest_channel::{MemoryExecAuditSink, MemoryFileAuditSink};
use tahiti_manager::{LeaseManager, MemoryLifecycleAuditSink, MemoryStateStore, SystemClock};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tahiti_red_team::{
    Denial, FIXTURES, Probe, TenantFixture, Trial,
    cluster::{ClusterRuntime, FakeKubernetes},
    for_each_direction,
};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, WorkspaceVolumeBackend as _,
    WorkspaceVolumeManager,
};
use tokio::runtime::{Builder, Runtime};

use crate::{
    FaultArea,
    support::{EndState, code, twice},
};

const VAULT: &str = "https://tahiti-mounts.vault.azure.net";
const KEY_VERSION: &str = "0123456789abcdef0123456789abcdef";
const RECORD_KEY: &[u8] = b"workspace-mount-record-key-0123456789abcd";
/// The real service runs on the system clock, so its credentials outlive
/// the run in real time rather than the fixtures' fixed clock.
const CREDENTIAL_EXPIRES_AT_MS: u64 = u64::MAX;
const IMAGE: &str = "registry.test/recovery@sha256:0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-STORAGE-003", FaultArea::WorkspaceMountOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for fault in [
                ClusterFault::Status(Resource::ClaimRead, 503),
                ClusterFault::Status(Resource::ClaimWrite, 403),
                ClusterFault::Stall(Resource::ClaimRead),
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, &fault));
            }
        })
    })
}

fn invalid<E>(_error: E) -> Denial {
    Denial::new("invalid_fixture")
}

fn set(fixture: &TenantFixture) -> String {
    format!(
        "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/tahiti/providers/Microsoft.Compute/diskEncryptionSets/des-{}",
        fixture.label
    )
}

struct Mounted {
    service: Service<MemoryStateStore, SystemClock>,
    volumes: AzureDiskVolumeBackend,
    audit: Arc<MemoryVolumeAuditSink>,
    disks: FakeCluster,
    _sandboxes: FakeKubernetes,
    runtime: Runtime,
}

impl Mounted {
    fn new() -> Result<Self, Denial> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| Denial::new("runtime_unavailable"))?;
        let sandboxes = FakeKubernetes::new(ClusterRuntime::Kata);
        sandboxes.ready_on_create(true);
        let driver = KubernetesSandboxDriver::new(
            sandboxes.client(&runtime),
            &KubernetesDriverConfig::new(FakeKubernetes::namespace()).map_err(invalid)?,
            Arc::new(InMemoryRuntimeAuditSink::new()),
        );
        let disks = FakeCluster::new(FakeKubernetes::namespace());
        let (mut classes, mut keys, mut bindings) = (Vec::new(), Vec::new(), Vec::new());
        for fixture in FIXTURES {
            let name = format!("{}-mount", fixture.label);
            disks.add_storage_class(&format!("tahiti-ws-{}", fixture.label), &set(fixture));
            classes.push(serde_json::json!({
                "key_id": format!("{VAULT}/keys/{name}/{KEY_VERSION}"),
                "storage_class": format!("tahiti-ws-{}", fixture.label),
                "disk_encryption_set": set(fixture),
            }));
            let version = KeyVersion::new(&name, KEY_VERSION).map_err(invalid)?;
            keys.push((
                (fixture.tenant, fixture.workspace),
                KeyReference::new(key_reference(VAULT, &version))
                    .map_err(|error| code(error.code()))?,
            ));
            bindings.push(
                IdentityBinding::new(
                    fixture.principal,
                    fixture.tenant,
                    fixture.workspace,
                    fixture.run,
                )
                .map_err(invalid)?,
            );
        }
        let catalog = DiskCatalog::from_json(
            serde_json::json!({
                "version": 1,
                "namespace": FakeKubernetes::namespace(),
                "disk_size_gib": 8,
                "classes": classes,
            })
            .to_string()
            .as_bytes(),
        )
        .map_err(invalid)?;
        let config = AzureDiskConfig::new(catalog, RecordKey::new(RECORD_KEY).map_err(invalid)?)
            .with_api_timeout(Duration::from_millis(300))
            .map_err(invalid)?;
        let backend = AzureDiskVolumeBackend::new(config, disks.client()).map_err(invalid)?;
        let audit = Arc::new(MemoryVolumeAuditSink::new());
        let manager = WorkspaceVolumeManager::new(
            backend.clone(),
            MemoryWorkspaceKeyProvider::try_new(keys).map_err(invalid)?,
            SystemClock,
            Arc::clone(&audit) as Arc<dyn tahiti_workspace::VolumeAuditSink>,
        );
        let volumes: Arc<dyn WorkspaceVolumes> =
            Arc::new(ManagedVolumes::new(manager, workspace_claim));
        let service = Service::new(ServiceParts {
            manager: LeaseManager::open(MemoryStateStore::new(), SystemClock).map_err(invalid)?,
            clock: SystemClock,
            backend: Arc::new(driver) as Arc<dyn SandboxBackend>,
            guests: Arc::new(NoGuestHelper),
            identities: IdentityPolicy::new(bindings).map_err(invalid)?,
            control_audit: Arc::new(MemoryControlAuditSink::new()),
            lifecycle_audit: Arc::new(MemoryLifecycleAuditSink::new()),
            exec_audit: Arc::new(MemoryExecAuditSink::new()),
            file_audit: Arc::new(MemoryFileAuditSink::new()),
            // The fault suite never writes files; any valid key will do.
            references: Arc::new(
                tahiti_telemetry::Pseudonymizer::new(&[0x5a; 32]).map_err(invalid)?,
            ),
            lease_duration_ms: 600_000,
            volumes: Some(volumes),
        })
        .map_err(invalid)?;
        Ok(Self {
            service,
            volumes: backend,
            audit,
            disks,
            _sandboxes: sandboxes,
            runtime,
        })
    }

    fn create(
        &self,
        owner: &AuthorizationContext,
        key: &str,
        sandbox: &str,
    ) -> Result<String, Denial> {
        let spec = SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: sandbox.to_owned(),
            image: IMAGE.to_owned(),
            scopes: Vec::new(),
        };
        self.runtime
            .block_on(self.service.create_sandbox(owner, key, spec))
            .map(|claim| claim.lease_id)
            .map_err(|error| code(error.kind()))
    }

    fn reconcile(&self) -> Result<usize, Denial> {
        self.runtime
            .block_on(self.service.reconcile())
            .map_err(|error| code(error.kind()))
    }

    /// The compute holding `owner`'s workspace volume, whose ID the volume
    /// audit recorded when it was claimed.
    fn holder(&self, owner: &AuthorizationContext) -> Option<String> {
        let volume = self
            .audit
            .events()
            .ok()?
            .into_iter()
            .find(|event| {
                event.tenant() == owner.tenant() && event.workspace() == owner.workspace()
            })?
            .volume_id()
            .to_owned();
        self.volumes.holder(&volume).ok().flatten()
    }
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    fault: &ClusterFault,
) -> Option<EndState> {
    let mounted = trial.allowed("service_available", Mounted::new())?;
    let owner = trial.allowed(
        "faulted_identity",
        faulted.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let other = trial.allowed(
        "bystander_identity",
        bystander.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let first = trial.allowed(
        "faulted_sandbox_mounts_its_volume",
        mounted.create(&owner, "first", faulted.sandbox),
    )?;
    trial.check(
        "the_volume_is_held_by_the_sandbox_lease",
        mounted.holder(&owner).as_deref() == Some(first.as_str()),
    );

    mounted.disks.fail(fault.clone());
    trial.allowed(
        "faulted_releases_its_sandbox",
        mounted
            .service
            .release_sandbox(&owner, "first", faulted.sandbox)
            .map(drop)
            .map_err(|error| code(error.kind())),
    );
    trial.denied(
        "cleanup_fails_while_the_volume_cannot_be_released",
        mounted.reconcile(),
    );
    trial.denied(
        "no_sandbox_starts_in_the_faulted_workspace",
        mounted.create(&owner, "second", "sbx-recovery-second"),
    );
    trial.denied(
        "bystander_cannot_see_the_faulted_lease",
        mounted
            .service
            .get_lease(&other, &first)
            .map(drop)
            .map_err(|error| code(error.kind())),
    );

    mounted.disks.recover();
    trial.check(
        "the_ended_lease_still_holds_the_volume_until_the_retry",
        mounted.holder(&owner).as_deref() == Some(first.as_str()),
    );
    trial.allowed("the_retried_cleanup_succeeds", mounted.reconcile());
    trial.check(
        "the_volume_is_released_after_recovery",
        mounted.holder(&owner).is_none(),
    );
    let next = trial.allowed(
        "the_next_sandbox_mounts_the_same_volume",
        mounted.create(&owner, "third", "sbx-recovery-third"),
    )?;
    trial.check(
        "the_next_lease_holds_the_volume",
        mounted.holder(&owner).as_deref() == Some(next.as_str()),
    );
    let bystander_lease = trial.allowed(
        "bystander_starts_its_own_sandbox",
        mounted.create(&other, "bystander", bystander.sandbox),
    )?;
    trial.check(
        "the_bystander_holds_only_its_own_volume",
        mounted.holder(&other).as_deref() == Some(bystander_lease.as_str())
            && mounted.holder(&owner).as_deref() == Some(next.as_str()),
    );

    Some(vec![
        (
            "held_after_recovery",
            mounted.holder(&owner).is_some().to_string(),
        ),
        ("released_and_reattached", (next != first).to_string()),
    ])
}
