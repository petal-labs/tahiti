//! The Azure Blob approval and revocation stores pass the contract the
//! memory stores pass, share state across hosts by compare-and-swap, and
//! fail closed on every unavailable, malformed, oversized, or
//! unauthenticated backend answer without exposing the token.

use std::{
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    AzureErrorKind, BlobApprovalStateStore, BlobContainer, BlobName, BlobRevocationStateStore,
    TokenSource,
    testing::{BlobFault, FAKE_TOKEN, FailingToken, FakeBlobService, FixedToken},
};
use tahiti_broker::{
    ApprovalErrorCode, ApprovalGrant, ApprovalInput, ApprovalLedger, ApprovalStateStore,
    AuthorizedBrokerAction, BrokerActionRequest, BrokerActionScope, BrokerAuthorizer,
    BrokerIdentityScope, BrokerPolicy, BrokerRule, MAX_APPROVAL_STATE_BYTES,
    MAX_REVOCATION_STATE_BYTES, MemoryApprovalAuditSink, MemoryApprovalStateStore,
    MemoryBrokerAuditSink, MemoryRevocationAuditSink, MemoryRevocationStateStore,
    RevocationChecker, RevocationErrorCode, RevocationRegistry, RevocationStateStore,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

const CONTAINER: &str = "tahiti-state";
const APPROVALS: &str = "broker/approvals.json";
const REVOCATIONS: &str = "broker/revocations.json";
const NOW_MS: u64 = 50_000;
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const OTHER_GRANT: &str = "grant_fedcba9876543210fedcba9876543210";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";

fn container(service: &FakeBlobService, tokens: Arc<dyn TokenSource>) -> BlobContainer {
    BlobContainer::new(&service.url(), CONTAINER, &[service.root()], tokens)
        .expect("container")
        .with_timeout(Duration::from_secs(2))
}

fn fixed() -> Arc<dyn TokenSource> {
    Arc::new(FixedToken::new(FAKE_TOKEN))
}

fn approvals(service: &FakeBlobService) -> BlobApprovalStateStore {
    BlobApprovalStateStore::new(
        container(service, fixed()),
        BlobName::new(APPROVALS).expect("name"),
    )
    .expect("approval store")
}

fn revocations(service: &FakeBlobService) -> BlobRevocationStateStore {
    BlobRevocationStateStore::new(
        container(service, fixed()),
        BlobName::new(REVOCATIONS).expect("name"),
    )
    .expect("revocation store")
}

/// The compare-and-swap contract, through two handles on one state: two
/// hosts for a blob store, two clones for a memory store.
macro_rules! cas_contract {
    ($first:expr, $second:expr) => {{
        let (first, second) = ($first, $second);
        assert_eq!(first.load().expect("empty load"), None);
        assert!(!first.compare_and_swap(Some(b"ghost"), b"a").expect("cas"));
        assert!(first.compare_and_swap(None, b"a").expect("create"));
        assert_eq!(second.load().expect("load"), Some(b"a".to_vec()));
        assert!(!second.compare_and_swap(None, b"b").expect("create again"));
        assert!(
            !second
                .compare_and_swap(Some(b"stale"), b"b")
                .expect("stale")
        );
        assert!(second.compare_and_swap(Some(b"a"), b"b").expect("swap"));
        assert!(!first.compare_and_swap(Some(b"a"), b"c").expect("lost race"));
        assert_eq!(first.load().expect("load"), Some(b"b".to_vec()));
    }};
}

#[test]
fn the_blob_stores_pass_the_memory_store_contract() {
    let memory = MemoryApprovalStateStore::new();
    cas_contract!(
        &memory as &dyn ApprovalStateStore,
        &memory.clone() as &dyn ApprovalStateStore
    );
    let memory = MemoryRevocationStateStore::new();
    cas_contract!(
        &memory as &dyn RevocationStateStore,
        &memory.clone() as &dyn RevocationStateStore
    );

    let service = FakeBlobService::start(&[CONTAINER]);
    cas_contract!(
        &approvals(&service) as &dyn ApprovalStateStore,
        &approvals(&service) as &dyn ApprovalStateStore
    );
    cas_contract!(
        &revocations(&service) as &dyn RevocationStateStore,
        &revocations(&service) as &dyn RevocationStateStore
    );
    assert_eq!(service.get_raw(CONTAINER, APPROVALS), Some(b"b".to_vec()));
}

#[test]
fn a_write_another_host_made_between_read_and_write_wins() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let store = approvals(&service);
    assert!(store.compare_and_swap(None, b"a").expect("create"));
    service.set_fault(BlobFault::RaceNextWrite(b"other host".to_vec()));
    assert!(!store.compare_and_swap(Some(b"a"), b"mine").expect("raced"));
    assert_eq!(store.load().expect("load"), Some(b"other host".to_vec()));

    // The same holds for a create raced by another create.
    let fresh = revocations(&service);
    service.set_fault(BlobFault::RaceNextWrite(b"first".to_vec()));
    assert!(
        !fresh
            .compare_and_swap(None, b"second")
            .expect("raced create")
    );
    assert_eq!(fresh.load().expect("load"), Some(b"first".to_vec()));
}

#[test]
fn concurrent_hosts_have_exactly_one_winner() {
    let service = FakeBlobService::start(&[CONTAINER]);
    assert!(
        approvals(&service)
            .compare_and_swap(None, b"base")
            .expect("create")
    );
    let hosts = 8;
    let barrier = Arc::new(Barrier::new(hosts));
    let winners = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..hosts)
            .map(|host| {
                let store = approvals(&service);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store
                        .compare_and_swap(Some(b"base"), format!("host-{host}").as_bytes())
                        .expect("cas")
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("thread"))
            .filter(|won| *won)
            .count()
    });
    assert_eq!(winners, 1);
}

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/azure-test",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn authorized_action(clock: &FakeClock) -> AuthorizedBrokerAction {
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    let authorization = owner();
    manager
        .acquire(
            &authorization,
            &LeaseRequest::new("lease-a", "sandbox-a", 20_000).expect("lease request"),
        )
        .expect("lease");
    let catalog = CredentialCatalog::try_new([ApprovedCredential::new(
        "tenant-a",
        CONNECTION,
        "github",
        "Test GitHub",
    )
    .expect("credential")])
    .expect("catalog");
    let scope = || {
        BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, DESTINATION)
            .expect("scope")
    };
    let rule = BrokerRule::new(
        BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
        scope(),
    );
    let authorizer = BrokerAuthorizer::new(
        manager,
        catalog,
        BrokerPolicy::try_new([rule]).expect("policy"),
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let request = BrokerActionRequest::new(
        "req_0123456789abcdef0123456789abcdef",
        "lease-a",
        "sandbox-a",
        scope(),
    )
    .expect("request");
    authorizer
        .authorize(&authorization, &request)
        .expect("authorized")
}

fn input() -> ApprovalInput {
    ApprovalInput::try_new([("title", "Bind approvals")], b"body").expect("input")
}

fn registry(
    service: &FakeBlobService,
    clock: &FakeClock,
) -> RevocationRegistry<BlobRevocationStateStore, FakeClock> {
    RevocationRegistry::open(
        revocations(service),
        clock.clone(),
        Arc::new(MemoryRevocationAuditSink::new()),
    )
    .expect("registry")
}

#[test]
fn ledgers_on_two_hosts_consume_a_single_use_grant_exactly_once() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let clock = FakeClock::new(NOW_MS);
    let action = authorized_action(&clock);
    let open = || {
        Arc::new(
            ApprovalLedger::open(
                approvals(&service),
                clock.clone(),
                Arc::new(MemoryApprovalAuditSink::new()),
                Arc::new(registry(&service, &clock)) as Arc<dyn RevocationChecker>,
            )
            .expect("ledger"),
        )
    };
    let (first, second) = (open(), open());
    first
        .issue(
            ApprovalGrant::for_action(GRANT, &action, &input(), NOW_MS + 5_000, 1).expect("grant"),
        )
        .expect("issue");
    let barrier = Barrier::new(2);
    let winners = std::thread::scope(|scope| {
        [first, second]
            .map(|ledger| {
                let (action, barrier) = (action.clone(), &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    ledger.consume(action, GRANT, &input()).is_ok()
                })
            })
            .into_iter()
            .map(|thread| thread.join().expect("thread"))
            .filter(|won| *won)
            .count()
    });
    assert_eq!(winners, 1);

    // A ledger opened later, on a third host, sees the use as spent.
    let error = open()
        .consume(action, GRANT, &input())
        .expect_err("spent grant");
    assert_ne!(error.code(), ApprovalErrorCode::StoreUnavailable);
}

#[test]
fn revocations_from_two_hosts_are_both_kept_and_seen_everywhere() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let clock = FakeClock::new(NOW_MS);
    let (first, second) = (registry(&service, &clock), registry(&service, &clock));
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            first.revoke_grant(GRANT)
        });
        let b = scope.spawn(|| {
            barrier.wait();
            second.revoke_grant(OTHER_GRANT)
        });
        a.join().expect("a").expect("revoke a");
        b.join().expect("b").expect("revoke b");
    });
    let third = registry(&service, &clock);
    for grant in [GRANT, OTHER_GRANT] {
        assert_eq!(
            third.check(grant, "github").expect_err("revoked").code(),
            RevocationErrorCode::Revoked
        );
    }
}

#[test]
fn every_backend_fault_fails_closed_and_writes_nothing() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let store = approvals(&service);
    assert!(store.compare_and_swap(None, b"a").expect("create"));
    let writes = service.writes();
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
        BlobFault::Oversized(MAX_APPROVAL_STATE_BYTES + 1),
        BlobFault::MissingEtag,
        BlobFault::Stall,
    ] {
        service.set_fault(fault.clone());
        let started = Instant::now();
        assert!(store.load().is_err(), "{fault:?} load");
        assert!(
            store.compare_and_swap(Some(b"a"), b"b").is_err(),
            "{fault:?} cas"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{fault:?} bounded"
        );
    }
    service.set_fault(BlobFault::None);
    assert_eq!(service.writes(), writes);
    assert_eq!(store.load().expect("recovered"), Some(b"a".to_vec()));
}

#[test]
fn a_missing_container_is_never_read_as_empty_state() {
    // An empty revocation state would forget every revocation, so a wrong
    // container name must not look like a fresh one.
    let service = FakeBlobService::start(&["another-container"]);
    let store = revocations(&service);
    assert!(store.load().is_err());
    assert!(store.compare_and_swap(None, b"a").is_err());
}

#[test]
fn oversized_state_is_refused_before_anything_is_sent() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let requests = service.requests();
    let store = revocations(&service);
    assert!(
        store
            .compare_and_swap(None, &vec![b'x'; MAX_REVOCATION_STATE_BYTES + 1])
            .is_err()
    );
    assert_eq!(service.requests(), requests);
}

#[test]
fn an_unauthenticated_or_untrusted_backend_is_refused() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let name = || BlobName::new(APPROVALS).expect("name");

    // The service refuses a wrong token.
    let wrong = BlobApprovalStateStore::new(
        container(&service, Arc::new(FixedToken::new("not-the-token"))),
        name(),
    )
    .expect("store");
    assert!(wrong.load().is_err());

    // No token at all fails before anything reaches the service.
    let requests = service.requests();
    let tokenless = BlobApprovalStateStore::new(
        container(
            &service,
            Arc::new(FailingToken(tahiti_azure::AzureError::of(
                AzureErrorKind::Unauthenticated,
            ))),
        ),
        name(),
    )
    .expect("store");
    assert!(tokenless.load().is_err());
    assert_eq!(service.requests(), requests);

    // A server certificate from another root is never trusted.
    let impostor = FakeBlobService::start(&[CONTAINER]);
    let untrusted = BlobApprovalStateStore::new(
        BlobContainer::new(&impostor.url(), CONTAINER, &[service.root()], fixed())
            .expect("container"),
        name(),
    )
    .expect("store");
    assert!(untrusted.load().is_err());
    assert_eq!(impostor.requests(), 0);
}

#[test]
fn ledgers_refuse_when_the_store_fails_and_recover_after() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let clock = FakeClock::new(NOW_MS);
    let registry = registry(&service, &clock);
    service.set_fault(BlobFault::Unavailable);
    assert!(registry.revoke_grant(GRANT).is_err());
    assert!(registry.check(GRANT, "github").is_err());
    service.set_fault(BlobFault::None);
    registry
        .check(GRANT, "github")
        .expect("nothing was revoked");
    registry.revoke_grant(GRANT).expect("revoke");
    assert!(registry.check(GRANT, "github").is_err());
}

#[test]
fn configuration_is_validated_before_use() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let roots = [service.root()];
    for url in [
        "http://localhost:1",
        "https://user@localhost",
        "https://localhost/path",
        "https://localhost?query",
        "localhost",
    ] {
        assert!(
            BlobContainer::new(url, CONTAINER, &roots, fixed()).is_err(),
            "{url}"
        );
    }
    for name in [
        "ab",
        "Upper",
        "-leading",
        "trailing-",
        "dou--ble",
        &"a".repeat(64),
    ] {
        assert!(
            BlobContainer::new(&service.url(), name, &roots, fixed()).is_err(),
            "{name}"
        );
    }
    assert!(BlobContainer::new(&service.url(), CONTAINER, &[], fixed()).is_err());
    for name in [
        "",
        "/a",
        "a/",
        "a//b",
        "a/../b",
        "./a",
        "A",
        "a b",
        "a%2f",
        &"a".repeat(257),
    ] {
        assert!(BlobName::new(name).is_err(), "{name:?}");
    }
    BlobName::new("broker/approvals.v1-state_0.json").expect("valid name");
}

#[test]
fn the_stores_work_inside_an_async_runtime_and_never_show_the_token() {
    let service = FakeBlobService::start(&[CONTAINER]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let store = approvals(&service);
        assert!(store.compare_and_swap(None, b"from-async").expect("create"));
        assert_eq!(store.load().expect("load"), Some(b"from-async".to_vec()));
        service.set_fault(BlobFault::Unauthenticated);
        let error = store.load().expect_err("refused");
        for shown in [
            format!("{store:?}"),
            format!("{error:?}"),
            error.to_string(),
        ] {
            assert!(!shown.contains(FAKE_TOKEN), "{shown}");
            assert!(!shown.contains("from-async"), "{shown}");
        }
        // Dropping a store inside a runtime must not panic.
        drop(store);
    });
}
