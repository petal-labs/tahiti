use std::sync::Arc;

use serde_json::Value;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    SnapshotIntegrityKey, SnapshotManifestManager, SnapshotManifestRequest, VolumeAuditDecision,
    VolumeBackendError, VolumeErrorCode, VolumeRetrySafety, WorkspaceVolumeBackend,
    WorkspaceVolumeManager, WorkspaceVolumeRecord,
};

const NOW_MS: u64 = 100_000;
const IMAGE_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const POLICY_VERSION: &str = "policy-2026-11-17.1";
const PAYLOAD: &[u8] = b"disk-only snapshot workspace fixture";

#[test]
fn disk_manifest_restores_expected_files_without_secret_state() {
    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a", NOW_MS + 60_000);
    let target = fixture
        .volumes
        .claim(&authorization, &cancellation)
        .expect("claim");
    let attachment = fixture
        .volumes
        .attach(&authorization, &target, "compute-old", &cancellation)
        .expect("attach");
    fixture
        .backend
        .write_fixture(&attachment, PAYLOAD)
        .expect("write fixture");
    let expected_checksum = fixture
        .backend
        .checksum(&attachment)
        .expect("initial checksum");
    let error = fixture
        .snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect_err("live writer blocks disk snapshot");
    assert_eq!(error.code(), VolumeErrorCode::Conflict);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    fixture
        .volumes
        .detach(&authorization, &attachment, &cancellation)
        .expect("detach");

    let request = request();
    let manifest = fixture
        .snapshots
        .create(&authorization, &target, &request, &cancellation)
        .expect("create manifest");
    assert_eq!(manifest.schema_version(), 1);
    assert_eq!(manifest.mechanism(), "disk");
    assert_eq!(manifest.image_digest(), IMAGE_DIGEST);
    assert_eq!(manifest.workspace_reference(), target.volume_id());
    assert_eq!(manifest.policy_version(), POLICY_VERSION);
    assert_eq!(manifest.content_checksum(), expected_checksum);
    assert_eq!(manifest.created_at_unix_ms(), NOW_MS);
    assert_eq!(manifest.integrity_key_version(), 1);
    assert_eq!(manifest.integrity_checksum().len(), 64);

    let bytes = manifest.to_bytes().expect("serialize manifest");
    let text = String::from_utf8(bytes.clone()).expect("utf8 JSON");
    for forbidden in [
        "token",
        "credential",
        "browser_profile",
        "process_memory",
        "grant",
        "keyref_",
        "run-a",
    ] {
        assert!(!text.contains(forbidden), "manifest leaked {forbidden}");
    }

    let restored = fixture
        .snapshots
        .restore(
            &authorization,
            &bytes,
            &request,
            "compute-new",
            &cancellation,
        )
        .expect("restore");
    assert_eq!(
        fixture
            .backend
            .checksum(&restored)
            .expect("restored checksum"),
        expected_checksum
    );
    assert_eq!(fixture.backend.attach_calls(), 2);
    let decisions: Vec<_> = fixture
        .audit
        .events()
        .expect("audit events")
        .iter()
        .map(tahiti_workspace::VolumeAuditEvent::decision)
        .collect();
    assert!(decisions.contains(&VolumeAuditDecision::SnapshotCreated));
    assert!(decisions.contains(&VolumeAuditDecision::RestoreAuthorized));
}

#[test]
fn tampered_cross_workspace_and_stale_manifests_fail_before_attach() {
    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a", NOW_MS + 60_000);
    let target = fixture
        .volumes
        .claim(&authorization, &cancellation)
        .expect("claim");
    let manifest = fixture
        .snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect("create manifest")
        .to_bytes()
        .expect("serialize manifest");
    let baseline_attach_calls = fixture.backend.attach_calls();

    let mut tampered: Value = serde_json::from_slice(&manifest).expect("manifest JSON");
    tampered["content_checksum"] = Value::String("b".repeat(64));
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &serde_json::to_vec(&tampered).expect("tampered JSON"),
            &request(),
            "compute-tampered",
            &cancellation,
        )
        .expect_err("tampered manifest");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);

    let error = fixture
        .snapshots
        .restore(
            &owner("workspace-b", NOW_MS + 60_000),
            &manifest,
            &request(),
            "compute-cross-workspace",
            &cancellation,
        )
        .expect_err("cross-workspace restore");
    assert_eq!(error.code(), VolumeErrorCode::NotFound);

    let different_image = SnapshotManifestRequest::new(
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        POLICY_VERSION,
    )
    .expect("different image request");
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &different_image,
            "compute-image-mismatch",
            &cancellation,
        )
        .expect_err("image mismatch");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);

    let wrong_key_manager = SnapshotManifestManager::new(
        fixture.backend.clone(),
        keys(),
        FakeClock::new(NOW_MS),
        fixture.audit.clone(),
        SnapshotIntegrityKey::new(1, [8; 32]).expect("different integrity key"),
    );
    let error = wrong_key_manager
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-wrong-key",
            &cancellation,
        )
        .expect_err("wrong integrity key");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);

    let stale_policy =
        SnapshotManifestRequest::new(IMAGE_DIGEST, "policy-stale").expect("stale policy request");
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &stale_policy,
            "compute-policy-mismatch",
            &cancellation,
        )
        .expect_err("policy mismatch");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);

    fixture
        .backend
        .tamper_fixture(&target, "payload", b"tampered disk")
        .expect("tamper disk");
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-disk-tampered",
            &cancellation,
        )
        .expect_err("disk checksum mismatch");
    assert_eq!(error.code(), VolumeErrorCode::Integrity);
    assert_eq!(fixture.backend.attach_calls(), baseline_attach_calls);
}

#[test]
fn schema_and_inputs_are_bounded_versioned_and_reject_secret_fields() {
    assert!(SnapshotIntegrityKey::new(0, [7; 32]).is_err());
    assert!(SnapshotIntegrityKey::new(1, [0; 32]).is_err());
    assert!(SnapshotManifestRequest::new("latest", POLICY_VERSION).is_err());
    assert!(SnapshotManifestRequest::new(IMAGE_DIGEST, "").is_err());
    assert!(SnapshotManifestRequest::new(IMAGE_DIGEST, "x".repeat(129)).is_err());

    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a", NOW_MS + 60_000);
    let target = fixture
        .volumes
        .claim(&authorization, &cancellation)
        .expect("claim");
    let bytes = fixture
        .snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect("create manifest")
        .to_bytes()
        .expect("serialize manifest");

    let mut future: Value = serde_json::from_slice(&bytes).expect("manifest JSON");
    future["schema_version"] = Value::from(2);
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &serde_json::to_vec(&future).expect("future JSON"),
            &request(),
            "compute-future",
            &cancellation,
        )
        .expect_err("unsupported version");
    assert_eq!(error.code(), VolumeErrorCode::InvalidRequest);

    let mut with_secret: Value = serde_json::from_slice(&bytes).expect("manifest JSON");
    with_secret["token"] = Value::String("must-never-be-accepted".to_owned());
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &serde_json::to_vec(&with_secret).expect("secret JSON"),
            &request(),
            "compute-secret",
            &cancellation,
        )
        .expect_err("unknown secret field");
    assert_eq!(error.code(), VolumeErrorCode::InvalidRequest);

    let oversized = vec![b' '; 4_097];
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &oversized,
            &request(),
            "compute-oversized",
            &cancellation,
        )
        .expect_err("oversized manifest");
    assert_eq!(error.code(), VolumeErrorCode::InvalidRequest);

    let expired = owner("workspace-a", NOW_MS);
    let error = fixture
        .snapshots
        .restore(
            &expired,
            &bytes,
            &request(),
            "compute-expired",
            &cancellation,
        )
        .expect_err("expired authorization");
    assert_eq!(error.code(), VolumeErrorCode::IdentityExpired);
}

#[test]
fn cancellation_audit_and_backend_failures_never_restore_compute() {
    let fixture = Fixture::new();
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a", NOW_MS + 60_000);
    let target = fixture
        .volumes
        .claim(&authorization, &cancellation)
        .expect("claim");
    let manifest = fixture
        .snapshots
        .create(&authorization, &target, &request(), &cancellation)
        .expect("create manifest")
        .to_bytes()
        .expect("serialize manifest");

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-cancelled",
            &cancelled,
        )
        .expect_err("cancelled restore");
    assert_eq!(error.code(), VolumeErrorCode::Cancelled);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);

    fixture.audit.fail();
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-audit-failure",
            &cancellation,
        )
        .expect_err("audit failure");
    assert_eq!(error.code(), VolumeErrorCode::AuditUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    fixture.audit.recover();

    fixture.backend.fail();
    let error = fixture
        .snapshots
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-backend-failure",
            &cancellation,
        )
        .expect_err("backend failure");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    fixture.backend.recover();
    assert_eq!(fixture.backend.attach_calls(), 0);

    let failing_attach = SnapshotManifestManager::new(
        FailingAttachBackend {
            inner: fixture.backend.clone(),
        },
        keys(),
        FakeClock::new(NOW_MS),
        fixture.audit.clone(),
        SnapshotIntegrityKey::new(1, [7; 32]).expect("integrity key"),
    );
    let error = failing_attach
        .restore(
            &authorization,
            &manifest,
            &request(),
            "compute-partial-failure",
            &cancellation,
        )
        .expect_err("attach outcome is uncertain");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Unsafe);
}

#[derive(Clone)]
struct FailingAttachBackend {
    inner: MemoryWorkspaceVolumeBackend,
}

impl WorkspaceVolumeBackend for FailingAttachBackend {
    fn ensure(
        &self,
        desired: &WorkspaceVolumeRecord,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        self.inner.ensure(desired)
    }

    fn inspect(&self, volume_id: &str) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        self.inner.inspect(volume_id)
    }

    fn snapshot_checksum(&self, volume_id: &str) -> Result<String, VolumeBackendError> {
        self.inner.snapshot_checksum(volume_id)
    }

    fn attach_snapshot(
        &self,
        _volume_id: &str,
        _compute_id: &str,
        _expected_checksum: &str,
    ) -> Result<(), VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }

    fn attach(&self, _volume_id: &str, _compute_id: &str) -> Result<(), VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }

    fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        self.inner.detach(volume_id, compute_id)
    }
}

fn owner(workspace: &str, expires_at_unix_ms: u64) -> AuthorizationContext {
    IdentityBinding::new(
        &format!("spiffe://tahiti.test/workload/{workspace}"),
        "tenant-a",
        workspace,
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(expires_at_unix_ms)
    .expect("credential")
}

fn request() -> SnapshotManifestRequest {
    SnapshotManifestRequest::new(IMAGE_DIGEST, POLICY_VERSION).expect("manifest request")
}

fn keys() -> MemoryWorkspaceKeyProvider {
    MemoryWorkspaceKeyProvider::try_new([
        (
            ("tenant-a", "workspace-a"),
            KeyReference::new("keyref_workspace_a_0123456789abcdef").expect("key ref"),
        ),
        (
            ("tenant-a", "workspace-b"),
            KeyReference::new("keyref_workspace_b_0123456789abcdef").expect("key ref"),
        ),
    ])
    .expect("key provider")
}

struct Fixture {
    backend: MemoryWorkspaceVolumeBackend,
    audit: Arc<MemoryVolumeAuditSink>,
    volumes:
        WorkspaceVolumeManager<MemoryWorkspaceVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>,
    snapshots: SnapshotManifestManager<
        MemoryWorkspaceVolumeBackend,
        MemoryWorkspaceKeyProvider,
        FakeClock,
    >,
}

impl Fixture {
    fn new() -> Self {
        let backend = MemoryWorkspaceVolumeBackend::new();
        let audit = Arc::new(MemoryVolumeAuditSink::new());
        Self {
            backend: backend.clone(),
            audit: audit.clone(),
            volumes: WorkspaceVolumeManager::new(
                backend.clone(),
                keys(),
                FakeClock::new(NOW_MS),
                audit.clone(),
            ),
            snapshots: SnapshotManifestManager::new(
                backend,
                keys(),
                FakeClock::new(NOW_MS),
                audit,
                SnapshotIntegrityKey::new(1, [7; 32]).expect("integrity key"),
            ),
        }
    }
}
