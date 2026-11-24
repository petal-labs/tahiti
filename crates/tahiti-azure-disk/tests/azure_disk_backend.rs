//! `AzureDiskVolumeBackend` against an in-process Kubernetes API, through
//! the same `WorkspaceVolumeManager` and `SnapshotManifestManager`
//! contract the memory backend passes in `tahiti-workspace`.

use std::{sync::Arc, time::Duration};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{KeyVersion, key_reference};
use tahiti_azure_disk::{
    AzureDiskConfig, AzureDiskVolumeBackend, DEFAULT_READER_IMAGE, DiskCatalog, DiskErrorKind,
    MAX_DISK_CLASSES, READER_SCRIPT, RecordKey,
    testing::{ClusterFault, FakeCluster, ReaderBehavior, Resource, Tamper},
    workspace_claim,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, SnapshotIntegrityKey,
    SnapshotManifestManager, SnapshotManifestRequest, VolumeAuditDecision, VolumeBackendErrorCode,
    VolumeErrorCode, VolumeRetrySafety, WorkspaceVolumeAttachment, WorkspaceVolumeBackend,
    WorkspaceVolumeError, WorkspaceVolumeManager, WorkspaceVolumeTarget,
};

const NOW_MS: u64 = 100_000;
const NAMESPACE: &str = "tahiti-workspaces";
const VAULT: &str = "https://tahiti-keys.vault.azure.net";
const VERSION: &str = "0123456789abcdef0123456789abcdef";
const PAYLOAD: &[u8] = b"persistent workspace fixture";
const RECORD_KEY: &[u8] = b"record-key-for-tests-only-0123456789abcdef";
const IMAGE_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn set(name: &str) -> String {
    format!(
        "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/tahiti-keys/providers/Microsoft.Compute/diskEncryptionSets/{name}"
    )
}

fn reference(key: &str) -> KeyReference {
    KeyReference::new(key_reference(
        VAULT,
        &KeyVersion::new(key, VERSION).expect("key version"),
    ))
    .expect("reference")
}

fn catalog_document() -> Value {
    json!({
        "version": 1,
        "namespace": NAMESPACE,
        "disk_size_gib": 8,
        "classes": [
            {"key_id": format!("{VAULT}/keys/workspace-a/{VERSION}"), "storage_class": "tahiti-ws-a", "disk_encryption_set": set("des-a")},
            {"key_id": format!("{VAULT}/keys/workspace-b/{VERSION}"), "storage_class": "tahiti-ws-b", "disk_encryption_set": set("des-b")},
        ],
    })
}

fn catalog() -> DiskCatalog {
    DiskCatalog::from_json(catalog_document().to_string().as_bytes()).expect("catalog")
}

fn keys() -> MemoryWorkspaceKeyProvider {
    MemoryWorkspaceKeyProvider::try_new([
        (("tenant-a", "workspace-a"), reference("workspace-a")),
        (("tenant-a", "workspace-b"), reference("workspace-b")),
    ])
    .expect("key provider")
}

fn owner(workspace: &str) -> AuthorizationContext {
    IdentityBinding::new(
        &format!("spiffe://tahiti.test/workload/{workspace}"),
        "tenant-a",
        workspace,
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(NOW_MS + 60_000)
    .expect("credential")
}

fn cluster() -> FakeCluster {
    let cluster = FakeCluster::new(NAMESPACE);
    cluster.add_storage_class("tahiti-ws-a", &set("des-a"));
    cluster.add_storage_class("tahiti-ws-b", &set("des-b"));
    cluster
}

fn backend_with(cluster: &FakeCluster, config: AzureDiskConfig) -> AzureDiskVolumeBackend {
    AzureDiskVolumeBackend::new(config, cluster.client()).expect("backend")
}

fn config() -> AzureDiskConfig {
    AzureDiskConfig::new(catalog(), RecordKey::new(RECORD_KEY).expect("record key"))
        .with_checksum_timeout(Duration::from_secs(2))
        .expect("checksum timeout")
        .with_api_timeout(Duration::from_millis(500))
        .expect("api timeout")
}

type Volumes =
    WorkspaceVolumeManager<AzureDiskVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>;

struct Fixture {
    cluster: FakeCluster,
    backend: AzureDiskVolumeBackend,
    audit: Arc<MemoryVolumeAuditSink>,
    volumes: Volumes,
}

impl Fixture {
    fn new() -> Self {
        let cluster = cluster();
        let backend = backend_with(&cluster, config());
        let audit = Arc::new(MemoryVolumeAuditSink::new());
        let volumes = Self::manager(&backend, &audit, NOW_MS);
        Self {
            cluster,
            backend,
            audit,
            volumes,
        }
    }

    fn manager(
        backend: &AzureDiskVolumeBackend,
        audit: &Arc<MemoryVolumeAuditSink>,
        now: u64,
    ) -> Volumes {
        WorkspaceVolumeManager::new(backend.clone(), keys(), FakeClock::new(now), audit.clone())
    }

    fn claim(&self, workspace: &str) -> WorkspaceVolumeTarget {
        self.volumes
            .claim(&owner(workspace), &CancellationToken::new())
            .expect("claim")
    }
}

#[test]
fn workspace_checksum_survives_compute_replacement_and_manager_restart() {
    let fixture = Fixture::new();
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = fixture.claim("workspace-a");
    assert_eq!(
        fixture.claim("workspace-a"),
        target,
        "claims are idempotent"
    );
    let first = fixture
        .volumes
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect("first attach");
    assert_eq!(
        fixture
            .volumes
            .attach(&authorization, &target, "compute-a", &cancellation)
            .expect("idempotent attach"),
        first
    );
    let error = fixture
        .volumes
        .attach(&authorization, &target, "compute-b", &cancellation)
        .expect_err("overlapping writer");
    assert_eq!(error.code(), VolumeErrorCode::Conflict);
    fixture.cluster.write(&first, "notes.txt", PAYLOAD);
    let checksum = fixture.cluster.checksum(&first);
    fixture
        .volumes
        .detach(&authorization, &first, &cancellation)
        .expect("detach");
    fixture
        .volumes
        .detach(&authorization, &first, &cancellation)
        .expect("idempotent detach");

    // A restarted manager on a new backend process reads the same claims.
    let restarted_backend = backend_with(&fixture.cluster, config());
    let restarted = Fixture::manager(&restarted_backend, &fixture.audit, NOW_MS + 1);
    let resumed = restarted
        .attach(&authorization, &target, "compute-b", &cancellation)
        .expect("replacement attach");
    assert_eq!(fixture.cluster.checksum(&resumed), checksum);
    assert_eq!(fixture.cluster.claims(), 1);

    let claim = fixture.cluster.claim(target.volume_id()).expect("claim");
    assert_eq!(claim["spec"]["accessModes"], json!(["ReadWriteOncePod"]));
    assert_eq!(claim["spec"]["storageClassName"], "tahiti-ws-a");
    assert_eq!(claim["spec"]["resources"]["requests"]["storage"], "8Gi");
    assert_eq!(
        claim["metadata"]["annotations"]["tahiti.dev/attached-compute"],
        "compute-b"
    );
    let events = fixture.audit.events().expect("audit");
    for decision in [
        VolumeAuditDecision::ClaimAuthorized,
        VolumeAuditDecision::AttachAuthorized,
        VolumeAuditDecision::DetachAuthorized,
    ] {
        assert!(events.iter().any(|event| event.decision() == decision));
    }
}

#[test]
fn workspace_cannot_attach_another_workspaces_volume_or_observe_its_data() {
    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let owner_b = owner("workspace-b");
    let target_b = fixture.claim("workspace-b");
    let attachment_b = fixture
        .volumes
        .attach(&owner_b, &target_b, "compute-b", &cancellation)
        .expect("attach B");
    fixture
        .cluster
        .write(&attachment_b, "private", b"workspace-b-private");

    let error = fixture
        .volumes
        .attach(&owner("workspace-a"), &target_b, "compute-a", &cancellation)
        .expect_err("cross-workspace attach");
    assert_eq!(error.code(), VolumeErrorCode::NotFound);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Never);
    assert!(!format!("{error:?} {error}").contains("workspace-b-private"));
    assert!(
        fixture.cluster.submitted_jobs().is_empty(),
        "no disk was read"
    );

    // Each workspace's disk is on its own key's storage class.
    let target_a = fixture.claim("workspace-a");
    let claim_a = fixture
        .cluster
        .claim(target_a.volume_id())
        .expect("claim A");
    assert_eq!(claim_a["spec"]["storageClassName"], "tahiti-ws-a");
}

type Prepare = Box<dyn Fn(&Fixture, &WorkspaceVolumeTarget)>;

/// A disk written and detached by its owner.
fn write_and_detach(fixture: &Fixture, target: &WorkspaceVolumeTarget) {
    let cancellation = CancellationToken::new();
    let attachment = fixture
        .volumes
        .attach(&owner("workspace-a"), target, "compute-a", &cancellation)
        .expect("attach");
    fixture
        .cluster
        .write(&attachment, "secret", b"must-not-leak");
    fixture
        .volumes
        .detach(&owner("workspace-a"), &attachment, &cancellation)
        .expect("detach");
}

/// Applies `tamper` to the claim.
fn tampered(tamper: Tamper) -> Prepare {
    Box::new(move |fixture, target| fixture.cluster.tamper(target.volume_id(), tamper.clone()))
}

/// Applies `tamper` once the claim's disk exists.
fn tampered_after_use(tamper: Tamper) -> Prepare {
    Box::new(move |fixture, target| {
        write_and_detach(fixture, target);
        fixture.cluster.tamper(target.volume_id(), tamper.clone());
    })
}

/// Every way a claim's record or encryption is changed or lost.
fn tamper_cases() -> Vec<(&'static str, Prepare)> {
    let annotation = |key, value: &str| tampered(Tamper::Annotation(key, value.to_owned()));
    vec![
        ("abandoned", annotation("tahiti.dev/abandoned", "true")),
        (
            "owner relabelled",
            annotation("tahiti.dev/owner-binding", &"b".repeat(32)),
        ),
        (
            "key relabelled",
            annotation(
                "tahiti.dev/key-reference",
                reference("workspace-b").as_str(),
            ),
        ),
        (
            "record MAC replaced",
            annotation("tahiti.dev/record-mac", &"0".repeat(64)),
        ),
        (
            "encryption denied",
            annotation("tahiti.dev/encrypted-at-rest", "false"),
        ),
        (
            "storage class encrypts with another set",
            tampered(Tamper::StorageClassParameter(
                "diskEncryptionSetID",
                set("des-b"),
            )),
        ),
        (
            "storage class deletes its disks",
            tampered(Tamper::ReclaimPolicy("Delete")),
        ),
        (
            "volume without the set",
            tampered_after_use(Tamper::VolumeAttribute(
                "diskEncryptionSetID",
                String::new(),
            )),
        ),
        (
            "claim shared by pods",
            tampered(Tamper::AccessModes(vec!["ReadWriteMany"])),
        ),
        ("disk gone", tampered_after_use(Tamper::DeleteVolume)),
        (
            "volume bound to another claim",
            tampered_after_use(Tamper::VolumeClaimedElsewhere),
        ),
        ("claim being deleted", tampered(Tamper::Deleting)),
    ]
}

#[test]
fn abandoned_relabelled_and_tampered_volumes_fail_closed_without_data_access() {
    let cancellation = CancellationToken::new();
    for (case, tamper) in tamper_cases() {
        let fixture = Fixture::new();
        let target = fixture.claim("workspace-a");
        tamper(&fixture, &target);
        let jobs = fixture.cluster.submitted_jobs().len();
        let error = fixture
            .volumes
            .attach(&owner("workspace-a"), &target, "compute-a", &cancellation)
            .expect_err(case);
        assert_eq!(error.code(), VolumeErrorCode::Integrity, "{case}");
        assert_eq!(error.retry_safety(), VolumeRetrySafety::Never, "{case}");
        assert!(
            !format!("{error:?} {error}").contains("must-not-leak"),
            "{case}"
        );
        assert_eq!(
            fixture.cluster.submitted_jobs().len(),
            jobs,
            "{case}: no disk was read"
        );
        // The backend itself refuses to attach it, whatever the manager does.
        let refused = fixture
            .backend
            .attach(target.volume_id(), "compute-a")
            .expect_err(case);
        assert_eq!(refused.code(), VolumeBackendErrorCode::Conflict, "{case}");
    }
}

#[test]
fn a_foreign_or_forged_claim_is_never_adopted() {
    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let target = fixture.claim("workspace-a");
    fixture.cluster.tamper(
        target.volume_id(),
        Tamper::RemoveAnnotation("tahiti.dev/volume-id"),
    );
    let error = fixture
        .volumes
        .claim(&owner("workspace-a"), &cancellation)
        .expect_err("a claim that is not ours");
    assert_eq!(error.code(), VolumeErrorCode::Conflict);

    // A holder written without the record key is not a holder.
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    fixture.cluster.tamper(
        target.volume_id(),
        Tamper::Annotation("tahiti.dev/attached-compute", "compute-a".to_owned()),
    );
    for result in [
        fixture.backend.attach(target.volume_id(), "compute-a"),
        fixture.backend.detach(target.volume_id(), "compute-a"),
        fixture
            .backend
            .snapshot_checksum(target.volume_id())
            .map(drop),
    ] {
        assert_eq!(
            result.expect_err("forged holder").code(),
            VolumeBackendErrorCode::Conflict
        );
    }

    // A claim recorded under another record key never verifies.
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    let other = AzureDiskConfig::new(
        catalog(),
        RecordKey::new(b"another-record-key-0123456789abcdef-xyz").expect("key"),
    );
    let stranger = backend_with(&fixture.cluster, other);
    assert!(
        !stranger
            .inspect(target.volume_id())
            .expect("record")
            .encrypted_at_rest()
    );
}

#[test]
fn a_lost_disk_is_abandoned_and_only_its_holder_detaches() {
    for tamper in [Tamper::DeleteVolume, Tamper::Phase("Lost")] {
        let fixture = Fixture::new();
        let target = fixture.claim("workspace-a");
        write_and_detach(&fixture, &target);
        fixture.cluster.tamper(target.volume_id(), tamper.clone());
        let record = fixture.backend.inspect(target.volume_id()).expect("record");
        assert!(record.abandoned(), "{tamper:?}");
    }

    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    fixture
        .backend
        .attach(target.volume_id(), "compute-a")
        .expect("attach");
    assert_eq!(
        fixture
            .backend
            .detach(target.volume_id(), "compute-b")
            .expect_err("another compute")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
    assert_eq!(
        fixture.cluster.claim(target.volume_id()).expect("claim")["metadata"]["annotations"]["tahiti.dev/attached-compute"],
        "compute-a"
    );
    fixture
        .backend
        .detach(target.volume_id(), "compute-a")
        .expect("the holder detaches");
}

#[test]
fn the_holder_is_read_from_the_claim_and_a_forged_one_is_refused() {
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    assert_eq!(
        fixture.backend.holder(target.volume_id()).expect("holder"),
        None
    );
    fixture
        .backend
        .attach(target.volume_id(), "lease-a")
        .expect("attach");
    assert_eq!(
        fixture
            .backend
            .holder(target.volume_id())
            .expect("holder")
            .as_deref(),
        Some("lease-a")
    );
    fixture.cluster.tamper(
        target.volume_id(),
        Tamper::Annotation("tahiti.dev/attached-compute", "lease-b".to_owned()),
    );
    assert_eq!(
        fixture
            .backend
            .holder(target.volume_id())
            .expect_err("forged")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
    assert_eq!(
        fixture
            .backend
            .holder(&format!("vol_{}", "f".repeat(32)))
            .expect_err("unknown")
            .code(),
        VolumeBackendErrorCode::NotFound
    );
    assert_eq!(
        workspace_claim(target.volume_id()),
        Some(format!(
            "tahiti-ws-{}",
            target.volume_id().trim_start_matches("vol_")
        ))
    );
    assert_eq!(workspace_claim("not-a-volume"), None);
}

#[test]
fn cancellation_audit_key_and_backend_uncertainty_never_attach() {
    let fixture = Fixture::new();
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = fixture.claim("workspace-a");
    let held = || {
        fixture
            .cluster
            .claim(target.volume_id())
            .is_some_and(|claim| {
                claim["metadata"]["annotations"]["tahiti.dev/attached-compute"].is_string()
            })
    };

    fixture.audit.fail();
    let error = fixture
        .volumes
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect_err("audit outage");
    assert_eq!(error.code(), VolumeErrorCode::AuditUnavailable);
    assert!(!held());
    fixture.audit.recover();

    for (fault, safety) in [
        (
            ClusterFault::Status(Resource::ClaimRead, 503),
            VolumeRetrySafety::Safe,
        ),
        (
            ClusterFault::Status(Resource::ClaimRead, 403),
            VolumeRetrySafety::Safe,
        ),
        (
            ClusterFault::Status(Resource::StorageClass, 500),
            VolumeRetrySafety::Safe,
        ),
        (
            ClusterFault::Malformed(Resource::ClaimRead),
            VolumeRetrySafety::Safe,
        ),
        (
            ClusterFault::Stall(Resource::ClaimRead),
            VolumeRetrySafety::Safe,
        ),
        // The write may have landed: the manager must not blindly retry.
        (
            ClusterFault::Status(Resource::ClaimWrite, 503),
            VolumeRetrySafety::Unsafe,
        ),
        (
            ClusterFault::Stall(Resource::ClaimWrite),
            VolumeRetrySafety::Unsafe,
        ),
    ] {
        fixture.cluster.fail(fault.clone());
        let error = fixture
            .volumes
            .attach(&authorization, &target, "compute-a", &cancellation)
            .expect_err("backend uncertainty");
        assert_eq!(
            error.code(),
            VolumeErrorCode::BackendUnavailable,
            "{fault:?}"
        );
        assert_eq!(error.retry_safety(), safety, "{fault:?}");
        assert!(!held(), "{fault:?}");
        fixture.cluster.recover();
    }

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .volumes
        .attach(&authorization, &target, "compute-a", &cancelled)
        .expect_err("cancelled");
    assert_eq!(error.code(), VolumeErrorCode::Cancelled);
    assert!(!held());
    fixture
        .volumes
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect("attached after recovery");
}

#[test]
fn concurrent_writers_lose_races_safely() {
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    // Two lost races, then the attach lands on a fresh read.
    fixture.cluster.fail(ClusterFault::LoseRaces(2));
    fixture
        .backend
        .attach(target.volume_id(), "compute-a")
        .expect("attached on the third attempt");
    fixture.cluster.recover();
    fixture
        .backend
        .detach(target.volume_id(), "compute-a")
        .expect("detach");
    // A claim that keeps changing is a conflict, never a blind write.
    fixture.cluster.fail(ClusterFault::LoseRaces(10));
    assert_eq!(
        fixture
            .backend
            .attach(target.volume_id(), "compute-a")
            .expect_err("contended")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
    fixture.cluster.recover();

    // Two backends racing for one claim: exactly one compute wins.
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    let other = backend_with(&fixture.cluster, config());
    let threads: Vec<_> = [(fixture.backend.clone(), "compute-a"), (other, "compute-b")]
        .into_iter()
        .map(|(backend, compute)| {
            let volume = target.volume_id().to_owned();
            std::thread::spawn(move || backend.attach(&volume, compute).is_ok())
        })
        .collect();
    let won = threads
        .into_iter()
        .map(|thread| thread.join().expect("thread"))
        .filter(|won| *won)
        .count();
    assert_eq!(won, 1);
}

fn snapshots(
    fixture: &Fixture,
) -> SnapshotManifestManager<AzureDiskVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock> {
    SnapshotManifestManager::new(
        fixture.backend.clone(),
        keys(),
        FakeClock::new(NOW_MS),
        fixture.audit.clone(),
        SnapshotIntegrityKey::new(1, [7; 32]).expect("integrity key"),
    )
}

fn request() -> SnapshotManifestRequest {
    SnapshotManifestRequest::new(IMAGE_DIGEST, "policy-2026-11-21.1").expect("request")
}

#[test]
fn a_detached_disk_snapshot_restores_onto_replacement_compute() {
    let fixture = Fixture::new();
    let snapshots = snapshots(&fixture);
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = fixture.claim("workspace-a");
    let attachment = fixture
        .volumes
        .attach(&authorization, &target, "compute-old", &cancellation)
        .expect("attach");
    fixture
        .cluster
        .write(&attachment, "src/main.rs", b"fn main() {}");
    fixture.cluster.write(&attachment, "notes.txt", PAYLOAD);
    let expected = fixture.cluster.checksum(&attachment);
    let error = snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect_err("a live writer blocks the snapshot");
    assert_eq!(error.code(), VolumeErrorCode::Conflict);
    assert_eq!(fixture.cluster.submitted_jobs(), Vec::<Value>::new());
    fixture
        .volumes
        .detach(&authorization, &attachment, &cancellation)
        .expect("detach");

    let manifest = snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect("manifest");
    assert_eq!(manifest.content_checksum(), expected);
    let bytes = manifest.to_bytes().expect("manifest bytes");
    let restored = snapshots
        .restore(
            &authorization,
            &bytes,
            &request(),
            "compute-new",
            &cancellation,
        )
        .expect("restore");
    assert_eq!(fixture.cluster.checksum(&restored), expected);
    assert_eq!(
        fixture.cluster.live_jobs(),
        0,
        "every checksum job was deleted"
    );

    // The reader is read-only, unprivileged but for reading, and pinned.
    // One reading for the manifest, and two for the restore: the manager's
    // check, then the backend's own, just before it attaches.
    let jobs = fixture.cluster.submitted_jobs();
    assert_eq!(jobs.len(), 3);
    for job in &jobs {
        let pod = &job["spec"]["template"]["spec"];
        let container = &pod["containers"][0];
        assert_eq!(container["image"], DEFAULT_READER_IMAGE);
        assert_eq!(
            container["command"],
            json!(["/bin/sh", "-c", READER_SCRIPT])
        );
        assert_eq!(container["volumeMounts"][0]["readOnly"], true);
        assert_eq!(pod["volumes"][0]["persistentVolumeClaim"]["readOnly"], true);
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        assert_eq!(
            container["securityContext"]["capabilities"],
            json!({"drop": ["ALL"], "add": ["DAC_OVERRIDE"]})
        );
        assert_eq!(job["spec"]["backoffLimit"], 0);
    }
}

/// A workspace disk written, detached, and captured in a manifest.
fn prepared() -> (Fixture, WorkspaceVolumeTarget, Vec<u8>) {
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a");
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    let attachment = fixture
        .volumes
        .attach(&authorization, &target, "compute-old", &cancellation)
        .expect("attach");
    fixture.cluster.write(&attachment, "notes.txt", PAYLOAD);
    fixture
        .volumes
        .detach(&authorization, &attachment, &cancellation)
        .expect("detach");
    let manifest = snapshots(&fixture)
        .create(&authorization, &target, &request(), &cancellation)
        .expect("manifest")
        .to_bytes()
        .expect("bytes");
    (fixture, target, manifest)
}

fn restore(
    fixture: &Fixture,
    manifest: &[u8],
) -> Result<WorkspaceVolumeAttachment, WorkspaceVolumeError> {
    snapshots(fixture).restore(
        &owner("workspace-a"),
        manifest,
        &request(),
        "compute-new",
        &CancellationToken::new(),
    )
}

fn held(fixture: &Fixture, target: &WorkspaceVolumeTarget) -> bool {
    fixture.cluster.claim(target.volume_id()).expect("claim")["metadata"]["annotations"]
        ["tahiti.dev/attached-compute"]
        .is_string()
}

#[test]
fn a_changed_disk_never_restores() {
    let (fixture, target, manifest) = prepared();
    fixture.cluster.tamper(
        target.volume_id(),
        Tamper::Content("notes.txt", b"changed".to_vec()),
    );
    let error = restore(&fixture, &manifest).expect_err("changed disk");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);
    assert!(!held(&fixture, &target));
    // A disk that changes after the manager's check is caught by the
    // backend's own reading.
    let current = fixture
        .backend
        .snapshot_checksum(target.volume_id())
        .expect("checksum");
    assert_eq!(
        fixture
            .backend
            .attach_snapshot(target.volume_id(), "compute-new", &"0".repeat(64))
            .expect_err("stale checksum")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
    assert!(!held(&fixture, &target));
    fixture
        .backend
        .attach_snapshot(target.volume_id(), "compute-new", &current)
        .expect("the current checksum attaches");
    assert_eq!(
        fixture
            .backend
            .attach_snapshot(target.volume_id(), "compute-new", &current)
            .expect_err("an attached disk is never re-read")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
}

#[test]
fn a_disk_attached_while_it_was_read_never_restores() {
    let (fixture, target, manifest) = prepared();
    // Another backend attaches, writes, and detaches between the reading
    // and the attach: the holder looks unchanged, but the disk may not be.
    fixture.cluster.fail(ClusterFault::AttachDuringChecksum);
    let checksum = fixture
        .backend
        .snapshot_checksum(target.volume_id())
        .expect("checksum");
    fixture.cluster.fail(ClusterFault::AttachDuringChecksum);
    assert_eq!(
        fixture
            .backend
            .attach_snapshot(target.volume_id(), "compute-new", &checksum)
            .expect_err("attached while read")
            .code(),
        VolumeBackendErrorCode::Conflict
    );
    assert!(!held(&fixture, &target));
    restore(&fixture, &manifest).expect("a quiet disk restores");
}

#[test]
fn an_unreadable_or_busy_disk_never_restores() {
    for behavior in [
        ReaderBehavior::Exit(1),
        ReaderBehavior::Exit(3),
        ReaderBehavior::Message("not a digest".to_owned()),
        ReaderBehavior::Message(format!("{}\n", "A".repeat(64))),
        ReaderBehavior::Message("a".repeat(5_000)),
        ReaderBehavior::FailAfterChecksum(2),
    ] {
        let (fixture, target, manifest) = prepared();
        fixture.cluster.reader(behavior.clone());
        let error = restore(&fixture, &manifest).expect_err("unreadable");
        assert_eq!(
            error.code(),
            VolumeErrorCode::BackendUnavailable,
            "{behavior:?}"
        );
        assert!(!held(&fixture, &target), "{behavior:?}");
        assert_eq!(fixture.cluster.live_jobs(), 0, "{behavior:?}");
    }

    // A pod outside Tahiti still mounts the disk: the reader cannot start,
    // and the checksum times out rather than reading a live disk.
    let (fixture, target, manifest) = prepared();
    fixture.cluster.mount(target.volume_id(), true);
    let started = std::time::Instant::now();
    let error = restore(&fixture, &manifest).expect_err("mounted elsewhere");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!held(&fixture, &target));
    assert_eq!(fixture.cluster.live_jobs(), 0);

    for fault in [
        ClusterFault::Status(Resource::Job, 403),
        ClusterFault::Status(Resource::Pods, 503),
    ] {
        let (fixture, target, manifest) = prepared();
        fixture.cluster.fail(fault.clone());
        let error = restore(&fixture, &manifest).expect_err("outage");
        assert_eq!(
            error.code(),
            VolumeErrorCode::BackendUnavailable,
            "{fault:?}"
        );
        assert!(!held(&fixture, &target), "{fault:?}");
    }
}

#[test]
fn a_claim_is_created_only_on_an_encrypting_storage_class() {
    let cancellation = CancellationToken::new();
    for (case, prepare) in [
        (
            "missing",
            Box::new(|_cluster: &FakeCluster| {}) as Box<dyn Fn(&FakeCluster)>,
        ),
        (
            "another set",
            Box::new(|cluster: &FakeCluster| {
                cluster.add_storage_class("tahiti-ws-a", &set("des-b"));
            }),
        ),
    ] {
        let cluster = FakeCluster::new(NAMESPACE);
        prepare(&cluster);
        let backend = backend_with(&cluster, config());
        let volumes = Fixture::manager(&backend, &Arc::new(MemoryVolumeAuditSink::new()), NOW_MS);
        let error = volumes
            .claim(&owner("workspace-a"), &cancellation)
            .expect_err(case);
        assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable, "{case}");
        assert_eq!(
            cluster.claims(),
            0,
            "{case}: no unencrypted disk was requested"
        );
    }

    // A workspace whose key has no disk class is refused the same way.
    let cluster = cluster();
    let backend = backend_with(&cluster, config());
    let unmapped = MemoryWorkspaceKeyProvider::try_new([(
        ("tenant-a", "workspace-a"),
        reference("workspace-unmapped"),
    )])
    .expect("keys");
    let volumes = WorkspaceVolumeManager::new(
        backend,
        unmapped,
        FakeClock::new(NOW_MS),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    assert_eq!(
        volumes
            .claim(&owner("workspace-a"), &cancellation)
            .expect_err("unmapped key")
            .code(),
        VolumeErrorCode::BackendUnavailable
    );
    assert_eq!(cluster.claims(), 0);
}

type Change = Box<dyn Fn(&mut Value)>;

#[test]
fn unsafe_configuration_is_refused() {
    let document = |change: &dyn Fn(&mut Value)| {
        let mut document = catalog_document();
        change(&mut document);
        DiskCatalog::from_json(document.to_string().as_bytes())
    };
    let refused: [(&str, Change); 13] = [
        ("version", Box::new(|doc| doc["version"] = json!(2))),
        ("unknown field", Box::new(|doc| doc["extra"] = json!(true))),
        (
            "namespace",
            Box::new(|doc| doc["namespace"] = json!("Tahiti_Workspaces")),
        ),
        ("zero size", Box::new(|doc| doc["disk_size_gib"] = json!(0))),
        (
            "huge size",
            Box::new(|doc| doc["disk_size_gib"] = json!(4_097)),
        ),
        ("no classes", Box::new(|doc| doc["classes"] = json!([]))),
        (
            "unversioned key",
            Box::new(|doc| {
                doc["classes"][0]["key_id"] = json!(format!("{VAULT}/keys/workspace-a"));
            }),
        ),
        (
            "http vault",
            Box::new(|doc| {
                doc["classes"][0]["key_id"] = json!(format!(
                    "http://tahiti-keys.vault.azure.net/keys/workspace-a/{VERSION}"
                ));
            }),
        ),
        (
            "storage class",
            Box::new(|doc| doc["classes"][0]["storage_class"] = json!("Tahiti WS")),
        ),
        (
            "set id",
            Box::new(|doc| {
                doc["classes"][0]["disk_encryption_set"] = json!("/subscriptions/x/des-a");
            }),
        ),
        (
            "duplicate key",
            Box::new(|doc| doc["classes"][1]["key_id"] = doc["classes"][0]["key_id"].clone()),
        ),
        (
            "duplicate class",
            Box::new(|doc| doc["classes"][1]["storage_class"] = json!("tahiti-ws-a")),
        ),
        (
            "duplicate set",
            Box::new(|doc| doc["classes"][1]["disk_encryption_set"] = json!(set("DES-A"))),
        ),
    ];
    for (case, change) in refused {
        assert_eq!(
            document(&*change).expect_err(case).kind(),
            DiskErrorKind::Configuration,
            "{case}"
        );
    }
    let too_many: Vec<Value> = (0..=MAX_DISK_CLASSES)
        .map(|index| {
            json!({
                "key_id": format!("{VAULT}/keys/key-{index}/{VERSION}"),
                "storage_class": format!("class-{index}"),
                "disk_encryption_set": set(&format!("des-{index}")),
            })
        })
        .collect();
    assert!(document(&|doc| doc["classes"] = json!(too_many)).is_err());
    assert!(DiskCatalog::from_json(&vec![b' '; 1_048_577]).is_err());

    for key in [&b"short"[..], &[7; 32][..], &[1; 65][..]] {
        assert!(RecordKey::new(key).is_err());
    }
    let base = || AzureDiskConfig::new(catalog(), RecordKey::new(RECORD_KEY).expect("key"));
    for image in ["busybox:1.37.0", "busybox@sha256:abc", "@sha256:"] {
        assert!(base().with_reader_image(image).is_err(), "{image}");
    }
    assert!(
        base()
            .with_reader_image(&format!(
                "tahiti.azurecr.io/busybox@sha256:{}",
                "a".repeat(64)
            ))
            .is_ok()
    );
    assert!(base().with_checksum_timeout(Duration::ZERO).is_err());
    assert!(
        base()
            .with_checksum_timeout(Duration::from_secs(1_801))
            .is_err()
    );
    assert!(base().with_api_timeout(Duration::from_secs(61)).is_err());
}

#[test]
fn no_record_key_or_key_reference_appears_in_debug_output_or_errors() {
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    let record_key = String::from_utf8_lossy(RECORD_KEY).into_owned();
    let debug = format!(
        "{:?} {:?} {:?} {:?}",
        fixture.backend,
        catalog(),
        RecordKey::new(RECORD_KEY).expect("key"),
        fixture.backend.inspect(target.volume_id()).expect("record")
    );
    for secret in [record_key.as_str(), "keyref_", "des-a"] {
        assert!(!debug.contains(secret), "{secret} in {debug}");
    }
    fixture
        .cluster
        .fail(ClusterFault::Status(Resource::ClaimRead, 500));
    let error = fixture
        .backend
        .inspect(target.volume_id())
        .expect_err("outage");
    assert_eq!(
        error.to_string(),
        "workspace volume backend operation failed"
    );
}

fn uid_of(fixture: &Fixture, target: &WorkspaceVolumeTarget) -> String {
    fixture
        .backend
        .resource(target.volume_id())
        .expect("resource")
        .resource_uid()
        .to_owned()
}

#[test]
fn a_retired_claim_is_signed_never_attaches_and_recovers_while_intact() {
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    let cancellation = CancellationToken::new();
    let first = fixture
        .volumes
        .attach(&owner("workspace-a"), &target, "compute-a", &cancellation)
        .expect("attach");
    fixture.cluster.write(&first, "notes", PAYLOAD);
    let before = fixture.cluster.checksum(&first);
    fixture
        .volumes
        .detach(&owner("workspace-a"), &first, &cancellation)
        .expect("detach");
    let uid = uid_of(&fixture, &target);
    let claim = fixture.cluster.claim(target.volume_id()).expect("claim");
    assert_eq!(claim["metadata"]["uid"].as_str(), Some(uid.as_str()));

    let retired = fixture
        .volumes
        .retire("tenant-a", "workspace-a", &uid, &cancellation)
        .expect("retire");
    assert!(!retired.already_retired());
    let claim = fixture.cluster.claim(target.volume_id()).expect("claim");
    assert_eq!(
        claim["metadata"]["annotations"]["tahiti.dev/abandoned"].as_str(),
        Some("true")
    );
    let resource = fixture
        .backend
        .resource(target.volume_id())
        .expect("resource");
    assert!(resource.retired() && !resource.terminating());
    // The marker is signed: the record still verifies, and attach refuses.
    assert!(resource.record().encrypted_at_rest());
    let refused = fixture
        .volumes
        .attach(&owner("workspace-a"), &target, "compute-b", &cancellation)
        .expect_err("retired");
    assert_eq!(refused.code(), VolumeErrorCode::Integrity);

    assert!(
        fixture
            .volumes
            .recover("tenant-a", "workspace-a", &uid, &cancellation)
            .expect("recover")
    );
    let attachment = fixture
        .volumes
        .attach(&owner("workspace-a"), &target, "compute-b", &cancellation)
        .expect("recovered volume attaches");
    // Its data survived the retirement.
    assert_eq!(fixture.cluster.checksum(&attachment), before);
    let error = fixture
        .volumes
        .retire("tenant-a", "workspace-a", &uid, &cancellation)
        .expect_err("attached");
    assert_eq!(error.code(), VolumeErrorCode::Attached);
}

#[test]
fn a_lost_or_deleting_claim_is_retired_but_never_recovered() {
    for (name, tamper) in [
        ("disk gone", Tamper::DeleteVolume),
        ("claim being deleted", Tamper::Deleting),
    ] {
        let fixture = Fixture::new();
        let target = fixture.claim("workspace-a");
        write_and_detach(&fixture, &target);
        let uid = uid_of(&fixture, &target);
        fixture.cluster.tamper(target.volume_id(), tamper);
        let cancellation = CancellationToken::new();

        assert!(
            fixture
                .backend
                .resource(target.volume_id())
                .expect("resource")
                .terminating(),
            "{name}"
        );
        fixture
            .volumes
            .retire("tenant-a", "workspace-a", &uid, &cancellation)
            .unwrap_or_else(|error| panic!("{name}: {:?}", error.code()));
        let error = fixture
            .volumes
            .recover("tenant-a", "workspace-a", &uid, &cancellation)
            .expect_err("unrecoverable");
        assert_eq!(error.code(), VolumeErrorCode::Unrecoverable, "{name}");
        // The backend refuses it too, whoever asks.
        let refused = fixture
            .backend
            .set_retired(target.volume_id(), &uid, false)
            .expect_err("never returns to service");
        assert_eq!(refused.code(), VolumeBackendErrorCode::Conflict, "{name}");
        assert!(
            fixture
                .backend
                .resource(target.volume_id())
                .expect("resource")
                .retired(),
            "{name}"
        );
    }
}

#[test]
fn lifecycle_commands_bind_to_the_claim_uid_and_a_verified_record() {
    let fixture = Fixture::new();
    let target = fixture.claim("workspace-a");
    write_and_detach(&fixture, &target);
    let cancellation = CancellationToken::new();

    let error = fixture
        .volumes
        .retire(
            "tenant-a",
            "workspace-a",
            "uid-another-claim",
            &cancellation,
        )
        .expect_err("another claim");
    assert_eq!(error.code(), VolumeErrorCode::Unconfirmed);
    // The backend re-checks the UID on the write itself.
    let refused = fixture
        .backend
        .set_retired(target.volume_id(), "uid-another-claim", true)
        .expect_err("another claim");
    assert_eq!(refused.code(), VolumeBackendErrorCode::Conflict);

    // A marker set by hand fails the record's MAC, so it is never trusted
    // or re-signed.
    let uid = uid_of(&fixture, &target);
    fixture.cluster.tamper(
        target.volume_id(),
        Tamper::Annotation("tahiti.dev/abandoned", "true".to_owned()),
    );
    for result in [
        fixture
            .volumes
            .recover("tenant-a", "workspace-a", &uid, &cancellation)
            .map(|_changed| ()),
        fixture
            .volumes
            .retire("tenant-a", "workspace-a", &uid, &cancellation)
            .map(|_retired| ()),
    ] {
        assert_eq!(
            result.expect_err("unverified").code(),
            VolumeErrorCode::Integrity
        );
    }
}
