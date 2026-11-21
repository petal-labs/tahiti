use std::sync::Arc;

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    FileVolumeAuditSink, KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider,
    MemoryWorkspaceVolumeBackend, VolumeAuditDecision, VolumeBackendError, VolumeBackendErrorCode,
    VolumeErrorCode, VolumeRetrySafety, WorkspaceVolumeBackend, WorkspaceVolumeManager,
    WorkspaceVolumeRecord,
};

const NOW_MS: u64 = 100_000;
const PAYLOAD: &[u8] = b"persistent workspace fixture";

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

#[test]
fn workspace_checksum_survives_compute_replacement_and_manager_restart() {
    let backend = MemoryWorkspaceVolumeBackend::new();
    let audit = Arc::new(MemoryVolumeAuditSink::new());
    let manager = WorkspaceVolumeManager::new(
        backend.clone(),
        keys(),
        FakeClock::new(NOW_MS),
        audit.clone(),
    );
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();

    let target = manager.claim(&authorization, &cancellation).expect("claim");
    assert_eq!(
        manager
            .claim(&authorization, &cancellation)
            .expect("idempotent claim"),
        target
    );
    let first = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect("first attach");
    assert_eq!(
        manager
            .attach(&authorization, &target, "compute-a", &cancellation)
            .expect("idempotent attach"),
        first
    );
    let error = manager
        .attach(&authorization, &target, "compute-b", &cancellation)
        .expect_err("overlapping writer denied");
    assert_eq!(error.code(), VolumeErrorCode::Conflict);
    backend
        .write_fixture(&first, PAYLOAD)
        .expect("write fixture");
    let checksum = backend.checksum(&first).expect("checksum");
    manager
        .detach(&authorization, &first, &cancellation)
        .expect("detach");
    manager
        .detach(&authorization, &first, &cancellation)
        .expect("idempotent detach");
    drop(manager);

    let restarted = WorkspaceVolumeManager::new(
        backend.clone(),
        keys(),
        FakeClock::new(NOW_MS + 1),
        audit.clone(),
    );
    let resumed = restarted
        .attach(&authorization, &target, "compute-b", &cancellation)
        .expect("replacement attach");
    assert_eq!(
        backend.checksum(&resumed).expect("resumed checksum"),
        checksum
    );
    assert_ne!(first.compute_id(), resumed.compute_id());
    assert_eq!(backend.volume_count().expect("volume count"), 1);

    let events = audit.events().expect("audit events");
    assert!(
        events
            .iter()
            .any(|event| event.decision() == VolumeAuditDecision::ClaimAuthorized)
    );
    assert!(
        events
            .iter()
            .any(|event| event.decision() == VolumeAuditDecision::AttachAuthorized)
    );
    assert!(
        events
            .iter()
            .any(|event| event.decision() == VolumeAuditDecision::DetachAuthorized)
    );
    assert!(events.iter().all(|event| {
        event.tenant() == "tenant-a"
            && event.workspace() == "workspace-a"
            && event.volume_id() == target.volume_id()
            && event.at_unix_ms() >= NOW_MS
            && !format!("{event:?}").contains("keyref_")
    }));
    assert!(
        events
            .iter()
            .any(|event| event.compute_id() == Some("compute-b"))
    );
}

#[test]
fn workspace_cannot_attach_another_workspaces_volume_or_observe_its_data() {
    let backend = MemoryWorkspaceVolumeBackend::new();
    let manager = WorkspaceVolumeManager::new(
        backend.clone(),
        keys(),
        FakeClock::new(NOW_MS),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    let cancellation = CancellationToken::new();
    let owner_b = owner("workspace-b");
    let target_b = manager.claim(&owner_b, &cancellation).expect("claim B");
    let attachment_b = manager
        .attach(&owner_b, &target_b, "compute-b", &cancellation)
        .expect("attach B");
    backend
        .write_fixture(&attachment_b, b"workspace-b-private")
        .expect("write B");

    let error = manager
        .attach(&owner("workspace-a"), &target_b, "compute-a", &cancellation)
        .expect_err("cross-workspace attach denied");
    assert_eq!(error.code(), VolumeErrorCode::NotFound);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Never);
    assert!(!format!("{error:?} {error}").contains("workspace-b-private"));
    assert_eq!(backend.payload_reads(), 0);
}

#[test]
fn abandoned_relabelled_and_tampered_volumes_fail_closed_without_data_access() {
    let cancellation = CancellationToken::new();
    for mutation in ["abandoned", "owner", "key", "encryption"] {
        let backend = MemoryWorkspaceVolumeBackend::new();
        let manager = WorkspaceVolumeManager::new(
            backend.clone(),
            keys(),
            FakeClock::new(NOW_MS),
            Arc::new(MemoryVolumeAuditSink::new()),
        );
        let authorization = owner("workspace-a");
        let target = manager.claim(&authorization, &cancellation).expect("claim");
        backend
            .tamper_fixture(&target, mutation, b"must-not-leak")
            .expect("tamper fixture");

        let error = manager
            .attach(&authorization, &target, "compute-a", &cancellation)
            .expect_err("tampered attach denied");
        assert_eq!(error.code(), VolumeErrorCode::Integrity);
        assert_eq!(error.retry_safety(), VolumeRetrySafety::Never);
        assert!(!format!("{error:?} {error}").contains("must-not-leak"));
        assert_eq!(backend.payload_reads(), 0);
    }
}

#[test]
fn cancellation_audit_key_and_backend_uncertainty_never_attach() {
    let backend = MemoryWorkspaceVolumeBackend::new();
    let audit = Arc::new(MemoryVolumeAuditSink::new());
    let key_provider = keys();
    let manager = WorkspaceVolumeManager::new(
        backend.clone(),
        key_provider.clone(),
        FakeClock::new(NOW_MS),
        audit.clone(),
    );
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = manager.claim(&authorization, &cancellation).expect("claim");

    audit.fail();
    let error = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect_err("audit outage");
    assert_eq!(error.code(), VolumeErrorCode::AuditUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    assert_eq!(backend.attach_calls(), 0);

    audit.recover();
    key_provider.fail();
    let error = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect_err("key outage");
    assert_eq!(error.code(), VolumeErrorCode::KeyUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    assert_eq!(backend.attach_calls(), 0);
    key_provider.recover();

    backend.fail();
    let error = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect_err("backend outage");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Safe);
    backend.recover();

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = manager
        .attach(&authorization, &target, "compute-a", &cancelled)
        .expect_err("cancelled");
    assert_eq!(error.code(), VolumeErrorCode::Cancelled);
    assert_eq!(backend.attach_calls(), 0);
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
        volume_id: &str,
        compute_id: &str,
        expected_checksum: &str,
    ) -> Result<(), VolumeBackendError> {
        self.inner
            .attach_snapshot(volume_id, compute_id, expected_checksum)
    }

    fn attach(&self, _volume_id: &str, _compute_id: &str) -> Result<(), VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }

    fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        self.inner.detach(volume_id, compute_id)
    }
}

#[test]
fn attach_partial_failure_is_explicitly_unsafe_to_retry() {
    let manager = WorkspaceVolumeManager::new(
        FailingAttachBackend {
            inner: MemoryWorkspaceVolumeBackend::new(),
        },
        keys(),
        FakeClock::new(NOW_MS),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = manager.claim(&authorization, &cancellation).expect("claim");
    let error = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect_err("partial attach failure");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    assert_eq!(error.retry_safety(), VolumeRetrySafety::Unsafe);
}

#[test]
fn volume_inputs_and_observable_surfaces_are_bounded_and_redacted() {
    assert!(KeyReference::new("").is_err());
    assert!(KeyReference::new("raw secret value").is_err());
    assert!(KeyReference::new(format!("keyref_{}", "a".repeat(129))).is_err());
    let key = KeyReference::new("keyref_test_0123456789abcdef").expect("key reference");
    assert_eq!(key.as_str(), "keyref_test_0123456789abcdef");
    let record = WorkspaceVolumeRecord::from_metadata(
        format!("vol_{}", "a".repeat(32)),
        "b".repeat(32),
        key.clone(),
        true,
        false,
    )
    .expect("backend metadata");
    assert!(record.encrypted_at_rest());
    assert!(!record.abandoned());
    assert_eq!(record.key_reference(), &key);
    assert_eq!(
        format!("{record:?}"),
        "WorkspaceVolumeRecord { redacted: true }"
    );
    assert!(
        WorkspaceVolumeRecord::from_metadata("bad", "b".repeat(32), key.clone(), true, false)
            .is_err()
    );
    assert!(
        WorkspaceVolumeRecord::from_metadata(
            format!("vol_{}", "a".repeat(32)),
            "bad",
            key,
            true,
            false,
        )
        .is_err()
    );
    for (error, code) in [
        (
            VolumeBackendError::not_found(),
            VolumeBackendErrorCode::NotFound,
        ),
        (
            VolumeBackendError::conflict(),
            VolumeBackendErrorCode::Conflict,
        ),
        (
            VolumeBackendError::unavailable(),
            VolumeBackendErrorCode::Unavailable,
        ),
    ] {
        assert_eq!(error.code(), code);
        assert_eq!(
            error.to_string(),
            "workspace volume backend operation failed"
        );
    }

    let backend = MemoryWorkspaceVolumeBackend::new();
    let manager = WorkspaceVolumeManager::new(
        backend,
        keys(),
        FakeClock::new(NOW_MS),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    let cancellation = CancellationToken::new();
    let target = manager
        .claim(&owner("workspace-a"), &cancellation)
        .expect("claim");
    let error = manager
        .attach(
            &owner("workspace-a"),
            &target,
            &"x".repeat(129),
            &cancellation,
        )
        .expect_err("oversized compute ID");
    assert_eq!(error.code(), VolumeErrorCode::InvalidRequest);
    assert_eq!(
        format!("{target:?}"),
        "WorkspaceVolumeTarget { redacted: true }"
    );
    assert!(!format!("{error:?} {error}").contains(&"x".repeat(32)));
}

#[test]
fn the_control_plane_releases_only_the_compute_it_names() {
    let backend = MemoryWorkspaceVolumeBackend::new();
    let audit = Arc::new(MemoryVolumeAuditSink::new());
    let manager = WorkspaceVolumeManager::new(
        backend.clone(),
        keys(),
        FakeClock::new(NOW_MS),
        audit.clone(),
    );
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = manager.claim(&authorization, &cancellation).expect("claim");
    manager
        .attach(&authorization, &target, "lease-a", &cancellation)
        .expect("attach");
    let releases = || {
        audit
            .events()
            .expect("audit")
            .iter()
            .filter(|event| event.decision() == VolumeAuditDecision::DetachAuthorized)
            .count()
    };

    // Another compute's release changes nothing.
    manager
        .release("tenant-a", "workspace-a", "lease-b", &cancellation)
        .expect("not held by lease-b");
    assert_eq!(
        backend
            .holder(target.volume_id())
            .expect("holder")
            .as_deref(),
        Some("lease-a")
    );
    assert_eq!(releases(), 0);

    // Uncertainty leaves the hold in place.
    backend.fail();
    let error = manager
        .release("tenant-a", "workspace-a", "lease-a", &cancellation)
        .expect_err("backend outage");
    assert_eq!(error.code(), VolumeErrorCode::BackendUnavailable);
    backend.recover();
    audit.fail();
    let error = manager
        .release("tenant-a", "workspace-a", "lease-a", &cancellation)
        .expect_err("audit outage");
    assert_eq!(error.code(), VolumeErrorCode::AuditUnavailable);
    audit.recover();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        manager
            .release("tenant-a", "workspace-a", "lease-a", &cancelled)
            .expect_err("cancelled")
            .code(),
        VolumeErrorCode::Cancelled
    );
    assert_eq!(
        backend
            .holder(target.volume_id())
            .expect("holder")
            .as_deref(),
        Some("lease-a")
    );

    // The holder's release is audited, then detaches; a retry is a no-op.
    manager
        .release("tenant-a", "workspace-a", "lease-a", &cancellation)
        .expect("release");
    assert_eq!(backend.holder(target.volume_id()).expect("holder"), None);
    assert_eq!(releases(), 1);
    let event = audit
        .events()
        .expect("audit")
        .into_iter()
        .find(|event| event.decision() == VolumeAuditDecision::DetachAuthorized)
        .expect("release event");
    assert_eq!(event.compute_id(), Some("lease-a"));
    assert_eq!(event.volume_id(), target.volume_id());
    manager
        .release("tenant-a", "workspace-a", "lease-a", &cancellation)
        .expect("retried release");
    assert_eq!(releases(), 1);
    manager
        .attach(&authorization, &target, "lease-b", &cancellation)
        .expect("the next compute attaches");

    // A workspace without a volume has nothing to release.
    manager
        .release("tenant-a", "workspace-b", "lease-a", &cancellation)
        .expect("no volume");
    for (tenant, workspace, compute) in [
        ("tenant-a", "workspace-a", "bad compute"),
        ("", "workspace-a", "lease-a"),
        ("tenant-a", "", "lease-a"),
    ] {
        assert_eq!(
            manager
                .release(tenant, workspace, compute, &cancellation)
                .expect_err("invalid")
                .code(),
            VolumeErrorCode::InvalidRequest
        );
    }
}

#[test]
fn a_file_volume_audit_sink_appends_private_json_lines() {
    let directory =
        std::env::temp_dir().join(format!("tahiti-volume-audit-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("directory");
    let path = directory.join("volume.jsonl");
    let _stale = std::fs::remove_file(&path);
    let backend = MemoryWorkspaceVolumeBackend::new();
    let manager = WorkspaceVolumeManager::new(
        backend,
        keys(),
        FakeClock::new(NOW_MS),
        Arc::new(FileVolumeAuditSink::new(&path)),
    );
    let authorization = owner("workspace-a");
    let cancellation = CancellationToken::new();
    let target = manager.claim(&authorization, &cancellation).expect("claim");
    manager
        .attach(&authorization, &target, "lease-a", &cancellation)
        .expect("attach");
    let written = std::fs::read_to_string(&path).expect("audit file");
    let lines: Vec<serde_json::Value> = written
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["decision"], "attach_authorized");
    assert_eq!(lines[1]["compute_id"], "lease-a");
    assert!(!written.contains("keyref_"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(format!("{:?}", FileVolumeAuditSink::new(&path)).contains("redacted"));
    std::fs::remove_dir_all(&directory).expect("cleanup");
}
