//! `FAULT-STORAGE-002`: the Kubernetes API behind `AzureDiskVolumeBackend`
//! (ADR-056) fails, refuses the backend, stops answering, or the checksum
//! reader cannot read the disk.
//!
//! Documented end state:
//! - Nothing attaches during the outage. A failed read is retry-safe. A
//!   failed claim write is reported unsafe to retry, because Kubernetes may
//!   have applied it, and the claim still has no holder.
//! - Another tenant can neither attach the volume during the outage nor
//!   after it.
//! - After recovery the owner's volume attaches, with the disk checksum it
//!   had before the outage, and a detached-disk restore attaches it again.

use std::{sync::Arc, time::Duration};

use tahiti_auth::AuthorizationContext;
use tahiti_azure::{KeyVersion, key_reference};
use tahiti_azure_disk::{
    AzureDiskConfig, AzureDiskVolumeBackend, DiskCatalog, RecordKey,
    testing::{ClusterFault, FakeCluster, ReaderBehavior, Resource},
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, SnapshotIntegrityKey,
    SnapshotManifestManager, SnapshotManifestRequest, VolumeRetrySafety, WorkspaceVolumeAttachment,
    WorkspaceVolumeError, WorkspaceVolumeManager,
};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, code, twice},
};

const NAMESPACE: &str = "tahiti-workspaces";
const VAULT: &str = "https://tahiti-recovery.vault.azure.net";
const KEY_VERSION: &str = "0123456789abcdef0123456789abcdef";
const RECORD_KEY: &[u8] = b"recovery-record-key-0123456789abcdefghij";
const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// How the cluster fails.
#[derive(Clone, Debug)]
enum Outage {
    /// The API fails this way.
    Api(ClusterFault),
    /// The checksum reader exits without a digest.
    Reader,
}

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-STORAGE-002", FaultArea::AzureDiskOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for outage in [
                Outage::Api(ClusterFault::Status(Resource::ClaimRead, 503)),
                Outage::Api(ClusterFault::Status(Resource::ClaimWrite, 403)),
                Outage::Api(ClusterFault::Status(Resource::StorageClass, 500)),
                Outage::Api(ClusterFault::Stall(Resource::ClaimRead)),
                Outage::Reader,
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, &outage));
            }
        })
    })
}

fn key_name(fixture: &TenantFixture) -> String {
    format!("{}-volume", fixture.label)
}

fn class(fixture: &TenantFixture) -> String {
    format!("tahiti-ws-{}", fixture.label)
}

fn set(fixture: &TenantFixture) -> String {
    format!(
        "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/tahiti/providers/Microsoft.Compute/diskEncryptionSets/des-{}",
        fixture.label
    )
}

type Volumes =
    WorkspaceVolumeManager<AzureDiskVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>;
type Snapshots =
    SnapshotManifestManager<AzureDiskVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>;

struct Disks {
    cluster: FakeCluster,
    volumes: Volumes,
    snapshots: Snapshots,
}

impl Disks {
    fn new() -> Result<Self, Denial> {
        let cluster = FakeCluster::new(NAMESPACE);
        let (mut classes, mut keys) = (Vec::new(), Vec::new());
        for fixture in FIXTURES {
            cluster.add_storage_class(&class(fixture), &set(fixture));
            classes.push(serde_json::json!({
                "key_id": format!("{VAULT}/keys/{}/{KEY_VERSION}", key_name(fixture)),
                "storage_class": class(fixture),
                "disk_encryption_set": set(fixture),
            }));
            let version = KeyVersion::new(&key_name(fixture), KEY_VERSION).map_err(invalid)?;
            let reference = KeyReference::new(key_reference(VAULT, &version))
                .map_err(|error| code(error.code()))?;
            keys.push(((fixture.tenant, fixture.workspace), reference));
        }
        let catalog = DiskCatalog::from_json(
            serde_json::json!({
                "version": 1,
                "namespace": NAMESPACE,
                "disk_size_gib": 8,
                "classes": classes,
            })
            .to_string()
            .as_bytes(),
        )
        .map_err(invalid)?;
        let config = AzureDiskConfig::new(catalog, RecordKey::new(RECORD_KEY).map_err(invalid)?)
            .with_api_timeout(Duration::from_millis(300))
            .map_err(invalid)?
            .with_checksum_timeout(Duration::from_secs(2))
            .map_err(invalid)?;
        let backend = AzureDiskVolumeBackend::new(config, cluster.client()).map_err(invalid)?;
        let keys = MemoryWorkspaceKeyProvider::try_new(keys).map_err(invalid)?;
        let audit = Arc::new(MemoryVolumeAuditSink::new());
        Ok(Self {
            volumes: WorkspaceVolumeManager::new(
                backend.clone(),
                keys.clone(),
                FakeClock::new(NOW_MS),
                audit.clone(),
            ),
            snapshots: SnapshotManifestManager::new(
                backend,
                keys,
                FakeClock::new(NOW_MS),
                audit,
                SnapshotIntegrityKey::new(1, [5; 32]).map_err(|error| code(error.code()))?,
            ),
            cluster,
        })
    }

    fn fail(&self, outage: &Outage) {
        match outage {
            Outage::Api(fault) => self.cluster.fail(fault.clone()),
            Outage::Reader => self.cluster.reader(ReaderBehavior::Exit(1)),
        }
    }

    fn recover(&self) {
        self.cluster.recover();
        self.cluster.reader(ReaderBehavior::Checksum);
    }

    /// `caller` attaches `owner`'s volume.
    fn attach(
        &self,
        caller: &AuthorizationContext,
        owner: &AuthorizationContext,
        compute: &str,
    ) -> Result<WorkspaceVolumeAttachment, WorkspaceVolumeError> {
        let cancellation = CancellationToken::new();
        let target = self.volumes.claim(owner, &cancellation)?;
        self.volumes.attach(caller, &target, compute, &cancellation)
    }

    fn held(&self, owner: &AuthorizationContext) -> bool {
        self.volumes
            .claim(owner, &CancellationToken::new())
            .ok()
            .and_then(|target| self.cluster.claim(target.volume_id()))
            .is_some_and(|claim| {
                claim["metadata"]["annotations"]["tahiti.dev/attached-compute"].is_string()
            })
    }
}

fn invalid<E>(_error: E) -> Denial {
    Denial::new("invalid_fixture")
}

fn denial<T>(result: Result<T, WorkspaceVolumeError>) -> Result<T, Denial> {
    result.map_err(|error| code(error.code()))
}

fn request() -> Result<SnapshotManifestRequest, Denial> {
    SnapshotManifestRequest::new(IMAGE_DIGEST, "policy-recovery.1")
        .map_err(|error| code(error.code()))
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    outage: &Outage,
) -> Option<EndState> {
    let disks = trial.allowed("cluster_available", Disks::new())?;
    let owner = trial.allowed(
        "faulted_identity",
        faulted.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let intruder = trial.allowed(
        "bystander_identity",
        bystander.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let first = trial.allowed(
        "faulted_attaches_volume",
        denial(disks.attach(&owner, &owner, "compute-before")),
    )?;
    disks
        .cluster
        .write(&first, "canary", faulted.canary.as_bytes());
    let written = disks.cluster.checksum(&first);
    trial.allowed(
        "faulted_detaches_volume",
        denial(
            disks
                .volumes
                .detach(&owner, &first, &CancellationToken::new()),
        ),
    )?;
    let manifest = trial.allowed(
        "faulted_snapshots_volume",
        request().and_then(|request| {
            denial(
                disks
                    .snapshots
                    .create(&owner, first.target(), &request, &CancellationToken::new())
                    .and_then(|manifest| manifest.to_bytes()),
            )
        }),
    )?;

    disks.fail(outage);
    let (during, restored_during) = match outage {
        Outage::Reader => {
            let restored = request().and_then(|request| {
                denial(disks.snapshots.restore(
                    &owner,
                    &manifest,
                    &request,
                    "compute-restored",
                    &CancellationToken::new(),
                ))
            });
            (None, Some(restored))
        }
        Outage::Api(_fault) => (Some(disks.attach(&owner, &owner, "compute-after")), None),
    };
    if let Some(during) = during {
        let expected = match outage {
            Outage::Api(ClusterFault::Status(Resource::ClaimWrite, _)) => VolumeRetrySafety::Unsafe,
            _other => VolumeRetrySafety::Safe,
        };
        trial.check(
            "outage_refusal_states_its_retry_safety",
            during
                .as_ref()
                .err()
                .is_some_and(|error| error.retry_safety() == expected),
        );
        trial.denied("attach_fails_closed_during_outage", denial(during));
    }
    if let Some(restored) = restored_during {
        trial.denied("restore_fails_closed_when_unreadable", restored);
    }
    trial.denied(
        "bystander_cannot_attach_during_outage",
        denial(disks.attach(&intruder, &owner, "compute-intruder")),
    );

    disks.recover();
    trial.check("the_outage_left_no_holder", !disks.held(&owner));
    let recovered = trial.allowed(
        "restore_succeeds_after_recovery",
        request().and_then(|request| {
            denial(disks.snapshots.restore(
                &owner,
                &manifest,
                &request,
                "compute-after",
                &CancellationToken::new(),
            ))
        }),
    )?;
    let restored = disks.cluster.checksum(&recovered);
    trial.check("data_survives_outage", restored == written);
    trial.denied(
        "bystander_cannot_attach_after_recovery",
        denial(disks.attach(&intruder, &owner, "compute-intruder")),
    );

    Some(vec![
        ("volume_attached", disks.held(&owner).to_string()),
        ("data_intact", (restored == written).to_string()),
    ])
}
