mod support;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use tahiti_driver::CancellationToken;
use tahiti_manager::{
    FakeClock, FileStateStore, IdempotentAcquireRequest, LeaseManager, LeaseRequest, LeaseTarget,
    ManagerErrorCode, MemoryPauseResumeAuditSink,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use support::{authorization, authorization_until};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[test]
fn lifecycle_and_lease_state_survive_manager_restart() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("manager-state.json");
    assert_eq!(
        format!(
            "{:?}",
            FileStateStore::open(&state_path).expect("state lock")
        ),
        "FileStateStore { path: redacted }"
    );
    let clock = FakeClock::new(5_000);
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");

    {
        let manager = LeaseManager::open(
            FileStateStore::open(&state_path).expect("state lock"),
            clock.clone(),
        )
        .expect("open first manager");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
            )
            .expect("acquire lease");
        manager
            .transition(&owner, &target, SandboxState::Ready)
            .expect("transition sandbox");
    }
    assert_private_permissions(&state_path);

    let restarted = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock.clone(),
    )
    .expect("restart manager");
    assert_eq!(
        restarted
            .status(&owner, &target)
            .expect("persisted status")
            .state,
        SandboxState::Ready
    );
    clock.set(5_200);
    assert_eq!(
        restarted
            .renew(&owner, &target, 1_000)
            .expect("renew persisted lease")
            .expires_at_unix_ms,
        6_200
    );
}

#[cfg(unix)]
fn assert_private_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path)
        .expect("state metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(not(unix))]
fn assert_private_permissions(_path: &Path) {}

#[test]
fn malformed_or_oversized_persisted_state_fails_closed() {
    let directory = TestDirectory::new();
    let malformed = directory.path().join("malformed.json");
    fs::write(&malformed, br#"{"records":[],"unknown":true}"#).expect("write fixture");
    assert!(
        LeaseManager::open(
            FileStateStore::open(&malformed).expect("state lock"),
            FakeClock::new(1)
        )
        .is_err()
    );

    let oversized = directory.path().join("oversized.json");
    fs::write(&oversized, vec![b' '; 1_048_577]).expect("write fixture");
    assert!(
        LeaseManager::open(
            FileStateStore::open(&oversized).expect("state lock"),
            FakeClock::new(1)
        )
        .is_err()
    );
}

#[test]
fn persistence_failure_does_not_commit_in_memory_state() {
    let directory = TestDirectory::new();
    let missing_parent = directory.path().join("missing");
    fs::create_dir(&missing_parent).expect("parent");
    let state_path = missing_parent.join("manager-state.json");
    let manager = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        FakeClock::new(1_000),
    )
    .expect("open without existing state");
    // Every save fails once the state's directory is gone.
    fs::remove_dir_all(&missing_parent).expect("remove the parent");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");

    assert!(
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request")
            )
            .is_err()
    );
    assert!(manager.status(&owner, &target).is_err());
}

#[test]
fn idempotent_acquisition_survives_manager_restart() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("manager-state.json");
    let clock = FakeClock::new(5_000);
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    let request = IdempotentAcquireRequest::new(
        "key-1",
        "lease-1",
        SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: "sandbox-1".to_owned(),
            image: "image@sha256:111".to_owned(),
            scopes: Vec::new(),
        },
        500,
    )
    .expect("request");
    let first = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock.clone(),
    )
    .expect("open first manager")
    .acquire_idempotent(&owner, &request)
    .expect("first acquisition");

    let replay = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock,
    )
    .expect("restart manager")
    .acquire_idempotent(&owner, &request)
    .expect("durable replay");
    assert_eq!(replay, first);
}

#[test]
fn terminal_conflict_survives_restart_after_resource_is_released() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("manager-state.json");
    let clock = FakeClock::new(5_000);
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    let request = idempotent_request("key-conflict", "lease-new", "sandbox-1");
    {
        let manager = LeaseManager::open(
            FileStateStore::open(&state_path).expect("state lock"),
            clock.clone(),
        )
        .expect("open first manager");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-active", "sandbox-1", 500).expect("request"),
            )
            .expect("occupy sandbox");
        assert!(manager.acquire_idempotent(&owner, &request).is_err());
        manager
            .release(
                &owner,
                &LeaseTarget::new("lease-active", "sandbox-1").expect("target"),
            )
            .expect("release original lease");
    }

    let error = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock,
    )
    .expect("restart manager")
    .acquire_idempotent(&owner, &request)
    .expect_err("recorded conflict must survive restart");
    assert_eq!(error.code(), ManagerErrorCode::Conflict);
}

#[test]
fn unknown_nested_idempotency_state_fails_closed() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("manager-state.json");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        FakeClock::new(5_000),
    )
    .expect("open manager")
    .acquire_idempotent(&owner, &idempotent_request("key-1", "lease-1", "sandbox-1"))
    .expect("acquire");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read persisted state"))
            .expect("decode persisted state");
    let record = state["idempotency"]
        .as_object_mut()
        .and_then(|records| records.values_mut().next())
        .and_then(serde_json::Value::as_object_mut)
        .expect("idempotency record");
    record.insert("unknown".to_owned(), serde_json::Value::Bool(true));
    fs::write(
        &state_path,
        serde_json::to_vec(&state).expect("encode malformed state"),
    )
    .expect("write malformed state");

    assert!(
        LeaseManager::open(
            FileStateStore::open(&state_path).expect("state lock"),
            FakeClock::new(5_000)
        )
        .is_err()
    );
}

#[test]
fn inconsistent_persisted_pause_state_fails_closed() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("manager-state.json");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    let manager = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        FakeClock::new(5_000),
    )
    .expect("open manager");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 1_000).expect("request"),
        )
        .expect("acquire");
    manager
        .pause(
            &owner,
            &LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
            &MemoryPauseResumeAuditSink::new(),
            &CancellationToken::new(),
        )
        .expect("pause");
    drop(manager);

    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read persisted state"))
            .expect("decode state");
    let record = state["records"]
        .get_mut("tenant-a:workspace-a:sandbox-1")
        .expect("the record is keyed by its owning workspace");
    record["pause_state"] = serde_json::Value::String("paused".to_owned());
    fs::write(
        &state_path,
        serde_json::to_vec(&state).expect("encode tampered state"),
    )
    .expect("write tampered state");

    assert!(
        LeaseManager::open(
            FileStateStore::open(&state_path).expect("state lock"),
            FakeClock::new(5_000)
        )
        .is_err()
    );
}

fn idempotent_request(key: &str, lease_id: &str, sandbox_id: &str) -> IdempotentAcquireRequest {
    IdempotentAcquireRequest::new(
        key,
        lease_id,
        SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: sandbox_id.to_owned(),
            image: "image@sha256:111".to_owned(),
            scopes: Vec::new(),
        },
        500,
    )
    .expect("idempotent request")
}

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tahiti-manager-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).expect("remove test directory");
    }
}
