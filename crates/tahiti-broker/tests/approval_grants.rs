use std::sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    ApprovalAuditDecision, ApprovalDenialReason, ApprovalErrorCode, ApprovalGrant, ApprovalInput,
    ApprovalLedger, ApprovalStateStore, BrokerActionRequest, BrokerActionScope, BrokerAuthorizer,
    BrokerCancellationToken, BrokerConnector, BrokerExecutor, BrokerIdentityScope, BrokerPolicy,
    BrokerRule, ConnectorError, ConnectorInvocation, ConnectorOutput, MemoryApprovalAuditSink,
    MemoryApprovalStateStore, MemoryBrokerAuditSink, MemoryRevocationAuditSink,
    MemoryRevocationStateStore, OAuthAccessToken, OAuthTokenError, OAuthTokenLifecycle,
    OAuthTokenResolver, ResponseProjection, RevocationChecker, RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

const NOW_MS: u64 = 50_000;
const LEASE_MS: u64 = 20_000;
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";
const ALTERNATE_DESTINATION: &str = "https://uploads.github.test";
const TOKEN: &str = "oauth_test_0123456789abcdef0123456789abcdef";

type TestAuthorizer = BrokerAuthorizer<MemoryStateStore, FakeClock>;

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/approval-test",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

struct Fixture {
    authorizer: TestAuthorizer,
    authorization: AuthorizationContext,
    clock: FakeClock,
}

impl Fixture {
    fn new() -> Self {
        let clock = FakeClock::new(NOW_MS);
        let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
        let authorization = owner();
        manager
            .acquire(
                &authorization,
                &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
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
        let identity =
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope");
        let rules = [DESTINATION, ALTERNATE_DESTINATION].map(|destination| {
            BrokerRule::new(
                identity.clone(),
                BrokerActionScope::new(
                    CONNECTION,
                    "github",
                    "issues.create",
                    RESOURCE,
                    destination,
                )
                .expect("scope"),
            )
        });
        let authorizer = BrokerAuthorizer::new(
            manager,
            catalog,
            BrokerPolicy::try_new(rules).expect("policy"),
            Arc::new(MemoryBrokerAuditSink::new()),
        );
        Self {
            authorizer,
            authorization,
            clock,
        }
    }

    fn action(&self, destination: &str) -> tahiti_broker::AuthorizedBrokerAction {
        let scope =
            BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, destination)
                .expect("scope");
        let request =
            BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope).expect("request");
        self.authorizer
            .authorize(&self.authorization, &request)
            .expect("authorized")
    }
}

fn input(title: &str, body: &[u8]) -> ApprovalInput {
    ApprovalInput::try_new([("labels", "security,broker"), ("title", title)], body)
        .expect("approval input")
}

fn revocations(clock: &FakeClock) -> Arc<dyn RevocationChecker> {
    Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("revocation registry"),
    )
}

struct FakeResolver;

impl OAuthTokenResolver for FakeResolver {
    fn resolve(
        &self,
        _credential: &CredentialReference,
        _connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        OAuthAccessToken::new(
            TOKEN.to_owned(),
            NOW_MS + 1_000,
            OAuthTokenLifecycle::Issued,
        )
    }
}

#[derive(Default)]
struct FakeConnector {
    calls: AtomicUsize,
}

impl BrokerConnector for FakeConnector {
    fn name(&self) -> &'static str {
        "github"
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        _token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        assert_eq!(invocation.action(), "issues.create");
        ConnectorOutput::try_new([("status", "created")])
    }
}

#[test]
fn exact_grant_is_consumed_once_audited_and_required_for_execution() {
    let fixture = Fixture::new();
    let action = fixture.action(DESTINATION);
    let approval_input = input("Bind approvals", br#"{"body":"exact"}"#);
    let audit = Arc::new(MemoryApprovalAuditSink::new());
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        audit.clone(),
        revocations(&fixture.clock),
    )
    .expect("ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(GRANT, &action, &approval_input, NOW_MS + 5_000, 1)
                .expect("grant"),
        )
        .expect("issue");
    let approved = ledger
        .consume(action, GRANT, &approval_input)
        .expect("consume");
    assert_eq!(approved.grant_id(), GRANT);

    let connector = Arc::new(FakeConnector::default());
    let executor = BrokerExecutor::new(
        Arc::new(FakeResolver),
        connector.clone(),
        ResponseProjection::try_new(["status"]).expect("projection"),
        fixture.clock.clone(),
    )
    .expect("executor");
    let result = executor
        .execute(approved, &BrokerCancellationToken::new())
        .expect("execution");
    assert_eq!(result.field("status"), Some("created"));
    assert_eq!(connector.calls.load(Ordering::Acquire), 1);

    let error = ledger
        .consume(fixture.action(DESTINATION), GRANT, &approval_input)
        .expect_err("replay denied");
    assert_eq!(error.code(), ApprovalErrorCode::Denied);
    let events = audit.events().expect("audit events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].decision(), ApprovalAuditDecision::Consumed);
    assert_eq!(events[0].remaining_uses(), Some(0));
    assert_eq!(events[1].decision(), ApprovalAuditDecision::Denied);
    assert_eq!(
        events[1].denial_reason(),
        Some(ApprovalDenialReason::Exhausted)
    );
}

#[test]
fn canonical_argument_order_matches_but_changed_arguments_body_and_destination_are_denied() {
    let fixture = Fixture::new();
    let action = fixture.action(DESTINATION);
    let original = input("Bind approvals", br#"{"body":"exact"}"#);
    let reordered = ApprovalInput::try_new(
        [("title", "Bind approvals"), ("labels", "security,broker")],
        br#"{"body":"exact"}"#,
    )
    .expect("reordered input");
    assert_eq!(original.digest(), reordered.digest());

    let audit = Arc::new(MemoryApprovalAuditSink::new());
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        audit.clone(),
        revocations(&fixture.clock),
    )
    .expect("ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(GRANT, &action, &original, NOW_MS + 5_000, 1).expect("grant"),
        )
        .expect("issue");

    for (candidate_action, candidate_input, expected) in [
        (
            fixture.action(DESTINATION),
            input("Changed title", br#"{"body":"exact"}"#),
            ApprovalDenialReason::Input,
        ),
        (
            fixture.action(DESTINATION),
            input("Bind approvals", br#"{"body":"changed"}"#),
            ApprovalDenialReason::Input,
        ),
        (
            fixture.action(ALTERNATE_DESTINATION),
            original.clone(),
            ApprovalDenialReason::Scope,
        ),
    ] {
        let error = ledger
            .consume(candidate_action, GRANT, &candidate_input)
            .expect_err("mutation denied");
        assert_eq!(error.code(), ApprovalErrorCode::Denied);
        assert_eq!(
            audit
                .events()
                .expect("events")
                .last()
                .expect("event")
                .denial_reason(),
            Some(expected)
        );
    }
    ledger
        .consume(fixture.action(DESTINATION), GRANT, &reordered)
        .expect("canonical match");
}

#[test]
fn expiry_replay_and_reopen_cannot_restore_a_consumed_use() {
    let fixture = Fixture::new();
    let store = MemoryApprovalStateStore::new();
    let approval_input = input("Bind approvals", b"body");
    let audit = Arc::new(MemoryApprovalAuditSink::new());
    let ledger = ApprovalLedger::open(
        store.clone(),
        fixture.clock.clone(),
        audit.clone(),
        revocations(&fixture.clock),
    )
    .expect("ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(
                GRANT,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 100,
                1,
            )
            .expect("grant"),
        )
        .expect("issue");
    fixture.clock.set(NOW_MS + 100);
    let error = ledger
        .consume(fixture.action(DESTINATION), GRANT, &approval_input)
        .expect_err("expired");
    assert_eq!(error.code(), ApprovalErrorCode::Denied);
    assert_eq!(
        audit
            .events()
            .expect("events")
            .last()
            .expect("event")
            .denial_reason(),
        Some(ApprovalDenialReason::Expired)
    );

    let second_grant = "grant_fedcba9876543210fedcba9876543210";
    fixture.clock.set(NOW_MS);
    ledger
        .issue(
            ApprovalGrant::for_action(
                second_grant,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 5_000,
                1,
            )
            .expect("grant"),
        )
        .expect("issue");
    ledger
        .consume(fixture.action(DESTINATION), second_grant, &approval_input)
        .expect("consume");
    drop(ledger);
    let reopened = ApprovalLedger::open(
        store,
        fixture.clock.clone(),
        audit,
        revocations(&fixture.clock),
    )
    .expect("reopen");
    let error = reopened
        .consume(fixture.action(DESTINATION), second_grant, &approval_input)
        .expect_err("durable replay denial");
    assert_eq!(error.code(), ApprovalErrorCode::Denied);
}

#[test]
fn concurrent_double_use_has_exactly_one_winner() {
    let fixture = Arc::new(Fixture::new());
    let approval_input = input("Bind approvals", b"body");
    let ledger = Arc::new(
        ApprovalLedger::open(
            MemoryApprovalStateStore::new(),
            fixture.clock.clone(),
            Arc::new(MemoryApprovalAuditSink::new()),
            revocations(&fixture.clock),
        )
        .expect("ledger"),
    );
    ledger
        .issue(
            ApprovalGrant::for_action(
                GRANT,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 5_000,
                1,
            )
            .expect("grant"),
        )
        .expect("issue");
    let barrier = Arc::new(Barrier::new(3));
    let results: Vec<_> = (0..2)
        .map(|_| {
            let fixture = fixture.clone();
            let ledger = ledger.clone();
            let input = approval_input.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let action = fixture.action(DESTINATION);
                barrier.wait();
                ledger.consume(action, GRANT, &input).is_ok()
            })
        })
        .collect();
    barrier.wait();
    let winners = results
        .into_iter()
        .map(|thread| thread.join().expect("thread"))
        .filter(|won| *won)
        .count();
    assert_eq!(winners, 1);
}

#[test]
fn concurrent_ledgers_sharing_a_store_have_exactly_one_winner() {
    let fixture = Arc::new(Fixture::new());
    let approval_input = input("Bind approvals", b"body");
    let store = MemoryApprovalStateStore::new();
    let first = Arc::new(
        ApprovalLedger::open(
            store.clone(),
            fixture.clock.clone(),
            Arc::new(MemoryApprovalAuditSink::new()),
            revocations(&fixture.clock),
        )
        .expect("first ledger"),
    );
    first
        .issue(
            ApprovalGrant::for_action(
                GRANT,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 5_000,
                1,
            )
            .expect("grant"),
        )
        .expect("issue");
    let second = Arc::new(
        ApprovalLedger::open(
            store,
            fixture.clock.clone(),
            Arc::new(MemoryApprovalAuditSink::new()),
            revocations(&fixture.clock),
        )
        .expect("second ledger"),
    );
    let barrier = Arc::new(Barrier::new(3));
    let results: Vec<_> = [first, second]
        .into_iter()
        .map(|ledger| {
            let fixture = fixture.clone();
            let input = approval_input.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let action = fixture.action(DESTINATION);
                barrier.wait();
                ledger.consume(action, GRANT, &input).is_ok()
            })
        })
        .collect();
    barrier.wait();
    let winners = results
        .into_iter()
        .map(|thread| thread.join().expect("thread"))
        .filter(|won| *won)
        .count();
    assert_eq!(winners, 1);
}

struct FailingAudit;

impl tahiti_broker::ApprovalAuditSink for FailingAudit {
    fn record(
        &self,
        _event: &tahiti_broker::ApprovalAuditEvent,
    ) -> Result<(), tahiti_broker::ApprovalAuditError> {
        Err(tahiti_broker::ApprovalAuditError::unavailable())
    }
}

#[derive(Clone, Default)]
struct FailingStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
    fail_saves: Arc<std::sync::atomic::AtomicBool>,
}

impl ApprovalStateStore for FailingStore {
    fn load(&self) -> Result<Option<Vec<u8>>, tahiti_broker::ApprovalStoreError> {
        Ok(self.state.lock().expect("state").clone())
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, tahiti_broker::ApprovalStoreError> {
        if self.fail_saves.load(Ordering::Acquire) {
            return Err(tahiti_broker::ApprovalStoreError::unavailable());
        }
        let mut current = self.state.lock().expect("state");
        if current.as_deref() != expected {
            return Ok(false);
        }
        *current = Some(state.to_vec());
        Ok(true)
    }
}

#[test]
fn persistence_and_audit_uncertainty_fail_closed_without_an_executable_approval() {
    let fixture = Fixture::new();
    let approval_input = input("Bind approvals", b"body");
    let store = FailingStore::default();
    let ledger = ApprovalLedger::open(
        store.clone(),
        fixture.clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        revocations(&fixture.clock),
    )
    .expect("ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(
                GRANT,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 5_000,
                1,
            )
            .expect("grant"),
        )
        .expect("issue");
    store.fail_saves.store(true, Ordering::Release);
    let error = ledger
        .consume(fixture.action(DESTINATION), GRANT, &approval_input)
        .expect_err("persistence failure");
    assert_eq!(error.code(), ApprovalErrorCode::StoreUnavailable);

    store.fail_saves.store(false, Ordering::Release);
    let audit_failure = ApprovalLedger::open(
        store.clone(),
        fixture.clock.clone(),
        Arc::new(FailingAudit),
        revocations(&fixture.clock),
    )
    .expect("reopen");
    let error = audit_failure
        .consume(fixture.action(DESTINATION), GRANT, &approval_input)
        .expect_err("audit failure");
    assert_eq!(error.code(), ApprovalErrorCode::AuditUnavailable);
    let reopened = ApprovalLedger::open(
        store,
        fixture.clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        revocations(&fixture.clock),
    )
    .expect("reopen after audit failure");
    let error = reopened
        .consume(fixture.action(DESTINATION), GRANT, &approval_input)
        .expect_err("failed audit burns use");
    assert_eq!(error.code(), ApprovalErrorCode::Denied);
}

#[test]
fn grant_inputs_and_all_observable_surfaces_are_bounded_and_redacted() {
    assert!(ApprovalInput::try_new([("bad/key", "value")], b"body").is_err());
    assert!(ApprovalInput::try_new([("key", "\u{0000}")], b"body").is_err());
    assert!(ApprovalInput::try_new([("key", "value")], &vec![0; 65_537]).is_err());
    let fixture = Fixture::new();
    let approval_input = input("Bind approvals", b"sensitive body");
    assert!(
        ApprovalGrant::for_action(
            "bad-grant",
            &fixture.action(DESTINATION),
            &approval_input,
            NOW_MS + 1,
            1,
        )
        .is_err()
    );
    assert!(
        ApprovalGrant::for_action(
            GRANT,
            &fixture.action(DESTINATION),
            &approval_input,
            NOW_MS + 1,
            0,
        )
        .is_err()
    );
    assert!(
        ApprovalGrant::for_action(
            GRANT,
            &fixture.action(DESTINATION),
            &approval_input,
            NOW_MS + LEASE_MS + 1,
            1,
        )
        .is_err(),
        "approval cannot outlive its authorized lease"
    );
    for surface in [
        format!("{approval_input:?}"),
        format!(
            "{:?}",
            ApprovalGrant::for_action(
                GRANT,
                &fixture.action(DESTINATION),
                &approval_input,
                NOW_MS + 1,
                1,
            )
            .expect("grant")
        ),
    ] {
        assert!(!surface.contains("sensitive body"));
        assert!(!surface.contains(RESOURCE));
    }
}

/// The arguments and body one call received.
type ReceivedInput = (Vec<(String, String)>, Vec<u8>);

/// Records the input each call receives.
#[derive(Default)]
struct RecordingConnector {
    seen: Mutex<Vec<ReceivedInput>>,
}

impl BrokerConnector for RecordingConnector {
    fn name(&self) -> &'static str {
        "github"
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        _token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        let arguments = invocation
            .argument_names()
            .map(|name| {
                (
                    name.to_owned(),
                    invocation.argument(name).unwrap_or_default().to_owned(),
                )
            })
            .collect();
        self.seen
            .lock()
            .expect("seen")
            .push((arguments, invocation.body().to_vec()));
        ConnectorOutput::try_new([("status", "created")])
    }
}

#[test]
fn the_connector_receives_exactly_the_approved_input() {
    let fixture = Fixture::new();
    let action = fixture.action(DESTINATION);
    let approval_input = input("Bind approvals", b"exact approved body");
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        revocations(&fixture.clock),
    )
    .expect("ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(GRANT, &action, &approval_input, NOW_MS + 5_000, 1)
                .expect("grant"),
        )
        .expect("issue");
    let approved = ledger
        .consume(action, GRANT, &approval_input)
        .expect("consume");
    let connector = Arc::new(RecordingConnector::default());
    BrokerExecutor::new(
        Arc::new(FakeResolver),
        connector.clone(),
        ResponseProjection::try_new(["status"]).expect("projection"),
        fixture.clock.clone(),
    )
    .expect("executor")
    .execute(approved, &BrokerCancellationToken::new())
    .expect("execution");
    let seen = connector.seen.lock().expect("seen");
    assert_eq!(
        seen.as_slice(),
        [(
            vec![
                ("labels".to_owned(), "security,broker".to_owned()),
                ("title".to_owned(), "Bind approvals".to_owned()),
            ],
            b"exact approved body".to_vec(),
        )]
    );
    assert_eq!(
        format!("{approval_input:?}"),
        "ApprovalInput { redacted: true }"
    );
}
