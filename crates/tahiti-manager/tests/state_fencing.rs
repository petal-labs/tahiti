//! The single manager is fenced (#146). An exclusive lock keeps a second
//! manager off the state file, and a rollback anchor kept outside it
//! refuses a restored older snapshot. So neither two managers nor a restore
//! can re-grant a released lease or replay a consumed idempotency key.

mod support;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use tahiti_manager::{
    FakeClock, FileStateStore, IdempotentAcquireRequest, LeaseManager, LeaseRequest, LeaseTarget,
    ManagerErrorCode, MemoryStateAnchor, StateAnchor as _,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use support::authorization;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

type Manager = LeaseManager<FileStateStore, FakeClock>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-state-fencing-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        let _ignored = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("test directory");
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn anchored(path: &Path, anchor: &MemoryStateAnchor) -> Result<Manager, ManagerErrorCode> {
    let store = FileStateStore::open(path).map_err(|error| error.code())?;
    LeaseManager::open_anchored(
        store,
        FakeClock::new(5_000),
        std::sync::Arc::new(anchor.clone()),
    )
    .map_err(|error| error.code())
}

fn target(lease: &str) -> LeaseTarget {
    LeaseTarget::new(lease, "sandbox-1").expect("target")
}

fn acquire(manager: &Manager, lease: &str) {
    acquire_on(manager, lease, "sandbox-1");
}

fn acquire_on(manager: &Manager, lease: &str, sandbox: &str) {
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new(lease, sandbox, 60_000).expect("request"),
        )
        .expect("acquire");
}

fn idempotent(key: &str) -> IdempotentAcquireRequest {
    IdempotentAcquireRequest::new(
        key,
        "lease-idem",
        SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: "sandbox-idem".to_owned(),
            image: "image@sha256:111".to_owned(),
            scopes: Vec::new(),
        },
        60_000,
    )
    .expect("request")
}

#[test]
fn a_second_manager_cannot_open_state_another_holds() {
    let directory = TestDirectory::new();
    let path = directory.file("state.json");
    let first = LeaseManager::open(
        FileStateStore::open(&path).expect("first lock"),
        FakeClock::new(5_000),
    )
    .expect("first manager");
    acquire(&first, "lease-1");

    let second = FileStateStore::open(&path).expect_err("state is held");
    assert_eq!(second.code(), ManagerErrorCode::StateHeld);

    drop(first);
    let restarted = LeaseManager::open(
        FileStateStore::open(&path).expect("the lock ends with its manager"),
        FakeClock::new(5_000),
    )
    .expect("restart");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    assert_eq!(
        restarted
            .status(&owner, &target("lease-1"))
            .expect("status")
            .state,
        SandboxState::Pending
    );
}

#[test]
fn a_restored_older_snapshot_never_regrants_a_released_lease() {
    let directory = TestDirectory::new();
    let (path, backup) = (directory.file("state.json"), directory.file("backup.json"));
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager = anchored(&path, &anchor).expect("open");
        acquire(&manager, "lease-1");
        fs::copy(&path, &backup).expect("back up");
        manager
            .release(&owner, &target("lease-1"))
            .expect("release");
    }

    fs::copy(&backup, &path).expect("restore the older snapshot");
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );

    // Losing the state file entirely is the oldest snapshot of all.
    fs::remove_file(&path).expect("lose the state");
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );
}

#[test]
fn a_restored_older_snapshot_never_replays_a_consumed_idempotency_key() {
    let directory = TestDirectory::new();
    let (path, backup) = (directory.file("state.json"), directory.file("backup.json"));
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager = anchored(&path, &anchor).expect("open");
        acquire(&manager, "lease-1");
        fs::copy(&path, &backup).expect("back up");
        manager
            .acquire_idempotent(&owner, &idempotent("key-1"))
            .expect("consume the key");
    }
    fs::copy(&backup, &path).expect("restore");
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );

    // The current state still opens, and the key replays its own lease.
    fs::remove_file(&path).expect("clear");
    let fresh = MemoryStateAnchor::new();
    let manager = anchored(&path, &fresh).expect("fresh state");
    let first = manager
        .acquire_idempotent(&owner, &idempotent("key-2"))
        .expect("acquire");
    assert_eq!(
        manager
            .acquire_idempotent(&owner, &idempotent("key-2"))
            .expect("replay"),
        first
    );
}

#[test]
fn of_two_managers_on_copies_of_one_state_the_stale_one_is_fenced() {
    let directory = TestDirectory::new();
    let (path_a, path_b) = (directory.file("a.json"), directory.file("b.json"));
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let first = anchored(&path_a, &anchor).expect("first");
    acquire(&first, "lease-1");
    // A copy of the same state, opened on another node.
    fs::copy(&path_a, &path_b).expect("copy");
    let second = anchored(&path_b, &anchor).expect("same state opens");

    first
        .release(&owner, &target("lease-1"))
        .expect("first releases");
    let renewed = second
        .renew(&owner, &target("lease-1"), 60_000)
        .expect_err("the released lease is never re-granted");
    assert_eq!(renewed.code(), ManagerErrorCode::StateRolledBack);
    // Once fenced, the stale manager answers nothing, not even a read.
    for code in [
        second
            .status(&owner, &target("lease-1"))
            .map(|_status| ())
            .err(),
        second
            .acquire_idempotent(&owner, &idempotent("key-1"))
            .map(|_lease| ())
            .err(),
    ]
    .map(|error| error.map(|error| error.code()))
    {
        assert_eq!(code, Some(ManagerErrorCode::StateRolledBack));
    }

    // The current manager keeps serving.
    acquire_on(&first, "lease-2", "sandbox-2");
    drop(second);
    assert_eq!(
        anchored(&path_b, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack),
        "the stale copy never opens again"
    );
}

#[test]
fn an_anchor_outage_fails_the_change_and_keeps_the_manager_consistent() {
    let directory = TestDirectory::new();
    let path = directory.file("state.json");
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let manager = anchored(&path, &anchor).expect("open");
    acquire(&manager, "lease-1");

    anchor.fail();
    let error = manager
        .release(&owner, &target("lease-1"))
        .expect_err("unanchored");
    assert_eq!(error.code(), ManagerErrorCode::Persistence);
    assert_eq!(
        manager
            .status(&owner, &target("lease-1"))
            .expect("status")
            .state,
        SandboxState::Pending,
        "a change the anchor did not record is not acknowledged"
    );

    anchor.recover();
    manager
        .release(&owner, &target("lease-1"))
        .expect("the retry commits");
    drop(manager);
    let restarted = anchored(&path, &anchor).expect("restart");
    assert!(
        restarted.renew(&owner, &target("lease-1"), 60_000).is_err(),
        "the release held"
    );
}

#[test]
fn a_crash_before_the_anchor_moved_keeps_the_last_write() {
    let directory = TestDirectory::new();
    let path = directory.file("state.json");
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager = anchored(&path, &anchor).expect("open");
        acquire(&manager, "lease-1");
        anchor.fail();
        assert!(manager.release(&owner, &target("lease-1")).is_err());
    }
    anchor.recover();
    // The file is one write ahead of the anchor, which nothing
    // acknowledged. It is the newest state, so it opens.
    let restarted = anchored(&path, &anchor).expect("the newest write opens");
    drop(restarted);
    anchored(&path, &anchor).expect("and the anchor caught up");
}

#[test]
fn a_lost_anchor_reply_never_fences_the_manager() {
    let directory = TestDirectory::new();
    let path = directory.file("state.json");
    let anchor = MemoryStateAnchor::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let manager = anchored(&path, &anchor).expect("open");
    acquire(&manager, "lease-1");

    // The anchor records the change, but its reply is lost.
    anchor.lose_replies();
    assert!(manager.release(&owner, &target("lease-1")).is_err());
    anchor.recover();
    manager
        .release(&owner, &target("lease-1"))
        .expect("the manager resynchronizes");
    acquire_on(&manager, "lease-2", "sandbox-2");
    drop(manager);
    anchored(&path, &anchor).expect("restart");
}

#[test]
fn an_unavailable_or_foreign_anchor_fails_closed_at_open() {
    let directory = TestDirectory::new();
    let path = directory.file("state.json");
    let anchor = MemoryStateAnchor::new();
    anchor.fail();
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::Persistence)
    );

    let malformed = MemoryStateAnchor::new();
    assert!(
        malformed
            .compare_and_swap(None, b"{\"not\":\"an anchor\"}")
            .expect("plant")
    );
    assert_eq!(
        anchored(&path, &malformed).err(),
        Some(ManagerErrorCode::Persistence)
    );
}

#[test]
fn enabling_the_anchor_adopts_the_current_state() {
    let directory = TestDirectory::new();
    let (path, backup) = (directory.file("state.json"), directory.file("backup.json"));
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager = LeaseManager::open(
            FileStateStore::open(&path).expect("lock"),
            FakeClock::new(5_000),
        )
        .expect("unanchored");
        acquire(&manager, "lease-1");
    }
    fs::copy(&path, &backup).expect("back up");
    let anchor = MemoryStateAnchor::new();
    {
        let manager = anchored(&path, &anchor).expect("adopted");
        manager
            .release(&owner, &target("lease-1"))
            .expect("release");
    }
    fs::copy(&backup, &path).expect("restore");
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );
}

#[test]
fn a_version_2_state_upgrades_and_is_anchored() {
    let directory = TestDirectory::new();
    let (path, backup) = (directory.file("state.json"), directory.file("backup.json"));
    {
        let manager = LeaseManager::open(
            FileStateStore::open(&path).expect("lock"),
            FakeClock::new(5_000),
        )
        .expect("open");
        acquire(&manager, "lease-1");
    }
    // The same state as a version-2 manager wrote it: no generation.
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
    state["version"] = 2.into();
    state.as_object_mut().expect("object").remove("generation");
    let version_2 = serde_json::to_vec(&state).expect("encode");
    fs::write(&path, &version_2).expect("write");
    fs::write(&backup, &version_2).expect("back up");

    let anchor = MemoryStateAnchor::new();
    let manager = anchored(&path, &anchor).expect("upgrades on open");
    let upgraded: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
    assert_eq!(upgraded["version"], 3);
    assert_eq!(upgraded["generation"], 1);
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .release(&owner, &target("lease-1"))
        .expect("release");
    drop(manager);

    // The version-2 file is now older than the anchor.
    fs::copy(&backup, &path).expect("restore");
    assert_eq!(
        anchored(&path, &anchor).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );
}
