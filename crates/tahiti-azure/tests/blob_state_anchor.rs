//! The manager's rollback anchor in an Azure blob (#146): it passes the
//! memory anchor's compare-and-swap contract, refuses a restored older
//! state and a stale manager on another host, and fails closed on every
//! uncertain backend answer.

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tahiti_auth::IdentityBinding;
use tahiti_azure::{
    BlobContainer, BlobName, BlobStateAnchor,
    testing::{BlobFault, FAKE_TOKEN, FakeBlobService, FixedToken},
};
use tahiti_manager::{
    FakeClock, FileStateStore, LeaseManager, LeaseRequest, LeaseTarget, MAX_ANCHOR_BYTES,
    ManagerErrorCode, MemoryStateAnchor, StateAnchor,
};

const CONTAINER: &str = "tahiti-state";
const ANCHOR: &str = "manager/anchor.json";

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn anchor(service: &FakeBlobService) -> BlobStateAnchor {
    let container = BlobContainer::new(
        &service.url(),
        CONTAINER,
        &[service.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .expect("container")
    .with_timeout(Duration::from_secs(2));
    BlobStateAnchor::new(container, BlobName::new(ANCHOR).expect("name")).expect("anchor")
}

fn contract(first: &dyn StateAnchor, second: &dyn StateAnchor) {
    assert_eq!(first.load().expect("empty"), None);
    assert!(!first.compare_and_swap(Some(b"ghost"), b"a").expect("cas"));
    assert!(first.compare_and_swap(None, b"a").expect("create"));
    assert_eq!(second.load().expect("load"), Some(b"a".to_vec()));
    assert!(!second.compare_and_swap(None, b"b").expect("create again"));
    assert!(second.compare_and_swap(Some(b"a"), b"b").expect("swap"));
    assert!(!first.compare_and_swap(Some(b"a"), b"c").expect("lost race"));
    assert_eq!(first.load().expect("load"), Some(b"b".to_vec()));
}

#[test]
fn the_blob_anchor_passes_the_memory_anchor_contract() {
    let memory = MemoryStateAnchor::new();
    contract(&memory, &memory.clone());
    let service = FakeBlobService::start(&[CONTAINER]);
    contract(&anchor(&service), &anchor(&service));
    assert_eq!(service.get_raw(CONTAINER, ANCHOR), Some(b"b".to_vec()));
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-blob-anchor-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        let _ignored = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("directory");
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

type Manager = LeaseManager<FileStateStore, FakeClock>;

fn open(path: &std::path::Path, service: &FakeBlobService) -> Result<Manager, ManagerErrorCode> {
    let store = FileStateStore::open(path).map_err(|error| error.code())?;
    LeaseManager::open_anchored(store, FakeClock::new(5_000), Arc::new(anchor(service)))
        .map_err(|error| error.code())
}

fn owner() -> tahiti_auth::AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/unit",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn lease() -> LeaseTarget {
    LeaseTarget::new("lease-1", "sandbox-1").expect("target")
}

#[test]
fn a_restored_state_and_a_stale_host_are_refused_through_the_blob() {
    let directory = Directory::new();
    let (path, backup, other) = (
        directory.0.join("state.json"),
        directory.0.join("backup.json"),
        directory.0.join("other-node.json"),
    );
    let service = FakeBlobService::start(&[CONTAINER]);
    let first = open(&path, &service).expect("open");
    first
        .acquire(
            &owner(),
            &LeaseRequest::new("lease-1", "sandbox-1", 60_000).expect("request"),
        )
        .expect("acquire");
    fs::copy(&path, &backup).expect("back up");
    fs::copy(&path, &other).expect("copy to another node");
    let stale = open(&other, &service).expect("the same state opens");

    first.release(&owner(), &lease()).expect("release");
    assert_eq!(
        stale
            .renew(&owner(), &lease(), 60_000)
            .expect_err("never re-granted")
            .code(),
        ManagerErrorCode::StateRolledBack
    );
    drop((first, stale));

    fs::copy(&backup, &path).expect("restore");
    assert_eq!(
        open(&path, &service).err(),
        Some(ManagerErrorCode::StateRolledBack)
    );
}

#[test]
fn every_uncertain_anchor_answer_fails_closed() {
    let directory = Directory::new();
    let path = directory.0.join("state.json");
    let service = FakeBlobService::start(&[CONTAINER]);
    {
        let manager = open(&path, &service).expect("open");
        manager
            .acquire(
                &owner(),
                &LeaseRequest::new("lease-1", "sandbox-1", 60_000).expect("request"),
            )
            .expect("the first commit writes the anchor");
    }
    assert!(service.get_raw(CONTAINER, ANCHOR).is_some());
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
        BlobFault::Oversized(MAX_ANCHOR_BYTES + 1),
        BlobFault::MissingEtag,
        BlobFault::Stall,
    ] {
        service.set_fault(fault.clone());
        assert_eq!(
            open(&path, &service).err(),
            Some(ManagerErrorCode::Persistence),
            "{fault:?}"
        );
    }
    service.set_fault(BlobFault::None);
    open(&path, &service).expect("recovered");

    // A missing container is never read as "no anchor yet".
    let elsewhere = FakeBlobService::start(&["another-container"]);
    assert_eq!(
        open(&directory.0.join("fresh.json"), &elsewhere).err(),
        Some(ManagerErrorCode::Persistence)
    );
}
