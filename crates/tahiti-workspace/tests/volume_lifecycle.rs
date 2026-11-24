//! Operator lifecycle for workspace volumes (#189): retire quarantines a
//! detached volume, recover undoes that while disk and key are intact, and
//! confirming destruction reports a purged key only when Key Vault is
//! certain. Every command is bound to the volume's resource UID and to one
//! tenant and workspace.

use std::sync::Arc;

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    KeyDestructionState, KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider,
    MemoryWorkspaceVolumeBackend, VolumeAuditDecision, VolumeErrorCode, WorkspaceVolumeBackend,
    WorkspaceVolumeManager, WorkspaceVolumeTarget,
};

const NOW_MS: u64 = 100_000;
const KEY_A: &str = "keyref_workspace_a_0123456789abcdef";

type Manager =
    WorkspaceVolumeManager<MemoryWorkspaceVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>;

struct Fixture {
    manager: Manager,
    backend: MemoryWorkspaceVolumeBackend,
    keys: MemoryWorkspaceKeyProvider,
    audit: Arc<MemoryVolumeAuditSink>,
    target: WorkspaceVolumeTarget,
    uid: String,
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

/// Workspace A's volume, claimed, written through one compute, and
/// detached. Workspace B shares no key unless `shared`.
fn fixture(shared: bool) -> Fixture {
    let key_b = if shared {
        KEY_A
    } else {
        "keyref_workspace_b_0123456789abcdef"
    };
    let keys = MemoryWorkspaceKeyProvider::try_new([
        (
            ("tenant-a", "workspace-a"),
            KeyReference::new(KEY_A).expect("key"),
        ),
        (
            ("tenant-a", "workspace-b"),
            KeyReference::new(key_b).expect("key"),
        ),
    ])
    .expect("keys");
    let backend = MemoryWorkspaceVolumeBackend::new();
    let audit = Arc::new(MemoryVolumeAuditSink::new());
    let manager = WorkspaceVolumeManager::new(
        backend.clone(),
        keys.clone(),
        FakeClock::new(NOW_MS),
        audit.clone(),
    );
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a");
    let target = manager.claim(&authorization, &cancellation).expect("claim");
    let attachment = manager
        .attach(&authorization, &target, "compute-a", &cancellation)
        .expect("attach");
    manager
        .detach(&authorization, &attachment, &cancellation)
        .expect("detach");
    let uid = backend
        .resource(target.volume_id())
        .expect("resource")
        .resource_uid()
        .to_owned();
    Fixture {
        manager,
        backend,
        keys,
        audit,
        target,
        uid,
    }
}

fn attachable(fixture: &Fixture) -> bool {
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a");
    fixture
        .manager
        .attach(&authorization, &fixture.target, "compute-b", &cancellation)
        .and_then(|attachment| {
            fixture
                .manager
                .detach(&authorization, &attachment, &cancellation)
        })
        .is_ok()
}

fn decisions(fixture: &Fixture) -> Vec<VolumeAuditDecision> {
    fixture
        .audit
        .events()
        .expect("events")
        .iter()
        .map(tahiti_workspace::VolumeAuditEvent::decision)
        .collect()
}

#[test]
fn retiring_quarantines_a_detached_volume_by_its_confirmed_uid() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();

    let wrong = fixture
        .manager
        .retire("tenant-a", "workspace-a", "uid-other", &cancellation)
        .expect_err("another resource");
    assert_eq!(wrong.code(), VolumeErrorCode::Unconfirmed);
    assert!(attachable(&fixture));

    let retired = fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect("retire");
    assert!(!retired.already_retired());
    assert_eq!(retired.key_name(), KEY_A);
    assert!(retired.key_exclusive());
    assert!(!attachable(&fixture), "a retired volume never attaches");
    assert!(
        fixture
            .backend
            .resource(fixture.target.volume_id())
            .expect("resource")
            .retired()
    );

    let again = fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect("idempotent");
    assert!(again.already_retired());
    let retirements = decisions(&fixture)
        .into_iter()
        .filter(|decision| *decision == VolumeAuditDecision::RetireAuthorized)
        .count();
    assert_eq!(retirements, 1);
}

#[test]
fn an_attached_volume_is_never_retired() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    let authorization = owner("workspace-a");
    let attachment = fixture
        .manager
        .attach(
            &authorization,
            &fixture.target,
            "compute-live",
            &cancellation,
        )
        .expect("attach");

    let error = fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect_err("attached");
    assert_eq!(error.code(), VolumeErrorCode::Attached);
    assert!(
        !fixture
            .backend
            .resource(fixture.target.volume_id())
            .expect("resource")
            .retired()
    );
    fixture
        .manager
        .detach(&authorization, &attachment, &cancellation)
        .expect("still detaches");
}

#[test]
fn a_shared_key_is_reported_before_anyone_destroys_it() {
    let fixture = fixture(true);
    let retired = fixture
        .manager
        .retire(
            "tenant-a",
            "workspace-a",
            &fixture.uid,
            &CancellationToken::new(),
        )
        .expect("retire");
    assert!(!retired.key_exclusive());
}

#[test]
fn recovery_restores_only_an_intact_retired_volume() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    let recover = || {
        fixture
            .manager
            .recover("tenant-a", "workspace-a", &fixture.uid, &cancellation)
    };
    assert!(!recover().expect("nothing to recover"));

    fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect("retire");
    // A deleted key cannot protect the disk again.
    fixture
        .keys
        .set_destruction("tenant-a", "workspace-a", KeyDestructionState::SoftDeleted)
        .expect("soft delete");
    assert_eq!(
        recover().expect_err("key deleted").code(),
        VolumeErrorCode::KeyUnavailable
    );
    assert!(!attachable(&fixture));

    fixture
        .keys
        .set_destruction("tenant-a", "workspace-a", KeyDestructionState::Present)
        .expect("restore key");
    assert!(recover().expect("recover"));
    assert!(attachable(&fixture));
    assert!(!recover().expect("idempotent"));
    assert!(decisions(&fixture).contains(&VolumeAuditDecision::RecoverAuthorized));
}

#[test]
fn a_lost_or_deleting_volume_cannot_be_recovered_but_can_be_retired() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    fixture
        .backend
        .tamper_fixture(&fixture.target, "lost", b"")
        .expect("lose the disk");

    let error = fixture
        .manager
        .recover("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect_err("lost");
    assert_eq!(error.code(), VolumeErrorCode::Unrecoverable);
    fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect("a lost volume is retired for destruction");
}

#[test]
fn destruction_is_confirmed_only_when_the_key_is_purged() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    let confirm = |uid: &str| {
        fixture
            .manager
            .confirm_destroyed("tenant-a", "workspace-a", uid, &cancellation)
    };
    assert_eq!(
        confirm(&fixture.uid).expect_err("not retired").code(),
        VolumeErrorCode::NotRetired
    );
    fixture
        .manager
        .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
        .expect("retire");
    assert_eq!(
        confirm("uid-other").expect_err("another resource").code(),
        VolumeErrorCode::Unconfirmed
    );

    assert_eq!(
        confirm(&fixture.uid).expect("present"),
        KeyDestructionState::Present
    );
    for state in [
        KeyDestructionState::SoftDeleted,
        KeyDestructionState::Purged,
    ] {
        fixture
            .keys
            .set_destruction("tenant-a", "workspace-a", state)
            .expect("set");
        assert_eq!(confirm(&fixture.uid).expect("state"), state);
    }
    assert!(decisions(&fixture).contains(&VolumeAuditDecision::DestructionConfirmed));

    // An uncertain answer is never "purged".
    fixture.keys.fail();
    assert_eq!(
        confirm(&fixture.uid).expect_err("uncertain").code(),
        VolumeErrorCode::KeyUnavailable
    );
}

#[test]
fn no_command_reaches_another_workspace() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    for workspace in ["workspace-b", "workspace-unknown"] {
        let error = fixture
            .manager
            .retire("tenant-a", workspace, &fixture.uid, &cancellation)
            .expect_err("not that workspace's volume");
        assert!(
            matches!(
                error.code(),
                VolumeErrorCode::Unconfirmed | VolumeErrorCode::KeyUnavailable
            ),
            "{workspace}"
        );
    }
    let error = fixture
        .manager
        .retire("tenant-b", "workspace-a", &fixture.uid, &cancellation)
        .expect_err("another tenant");
    assert!(matches!(
        error.code(),
        VolumeErrorCode::Unconfirmed | VolumeErrorCode::KeyUnavailable
    ));
    assert!(attachable(&fixture));
}

#[test]
fn nothing_changes_without_audit_or_an_intact_record() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    fixture.audit.fail();
    assert_eq!(
        fixture
            .manager
            .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
            .expect_err("unaudited")
            .code(),
        VolumeErrorCode::AuditUnavailable
    );
    fixture.audit.recover();
    assert!(attachable(&fixture));

    fixture
        .backend
        .tamper_fixture(&fixture.target, "owner", b"")
        .expect("tamper");
    assert_eq!(
        fixture
            .manager
            .retire("tenant-a", "workspace-a", &fixture.uid, &cancellation)
            .expect_err("tampered")
            .code(),
        VolumeErrorCode::Integrity
    );
    assert!(
        !fixture
            .backend
            .resource(fixture.target.volume_id())
            .expect("resource")
            .retired()
    );
}

#[test]
fn malformed_requests_are_refused() {
    let fixture = fixture(false);
    let cancellation = CancellationToken::new();
    for (tenant, workspace, uid) in [
        ("", "workspace-a", "uid-1"),
        ("tenant-a", "workspace a", "uid-1"),
        ("tenant-a", "workspace-a", ""),
        ("tenant-a", "workspace-a", "uid with space"),
    ] {
        assert_eq!(
            fixture
                .manager
                .retire(tenant, workspace, uid, &cancellation)
                .expect_err("malformed")
                .code(),
            VolumeErrorCode::InvalidRequest
        );
    }
}
