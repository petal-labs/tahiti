use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    ApprovalDenialReason, ApprovalErrorCode, ApprovalGrant, ApprovalInput, ApprovalLedger,
    BrokerActionRequest, BrokerActionScope, BrokerAuthorizer, BrokerCancellationToken,
    BrokerConnector, BrokerExecutionErrorCode, BrokerExecutor, BrokerIdentityScope, BrokerPolicy,
    BrokerRetrySafety, BrokerRule, ConnectorError, ConnectorInvocation, ConnectorOutput,
    MemoryApprovalAuditSink, MemoryApprovalStateStore, MemoryBrokerAuditSink,
    MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken, OAuthTokenError,
    OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection, RevocationAuditDecision,
    RevocationAuditError, RevocationAuditEvent, RevocationAuditSink, RevocationChecker,
    RevocationErrorCode, RevocationRegistry, RevocationStateStore, RevocationStoreError,
    RevocationTargetKind,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

const NOW_MS: u64 = 80_000;
const LEASE_MS: u64 = 20_000;
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";
const TOKEN: &str = "oauth_test_0123456789abcdef0123456789abcdef";

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/revocation-test",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

struct Fixture {
    authorizer: BrokerAuthorizer<MemoryStateStore, FakeClock>,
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
        let scope =
            BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, DESTINATION)
                .expect("scope");
        let policy = BrokerPolicy::try_new([BrokerRule::new(
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
            scope,
        )])
        .expect("policy");
        let catalog = CredentialCatalog::try_new([ApprovedCredential::new(
            "tenant-a",
            CONNECTION,
            "github",
            "Test GitHub",
        )
        .expect("credential")])
        .expect("catalog");
        Self {
            authorizer: BrokerAuthorizer::new(
                manager,
                catalog,
                policy,
                Arc::new(MemoryBrokerAuditSink::new()),
            ),
            authorization,
            clock,
        }
    }

    fn action(&self) -> tahiti_broker::AuthorizedBrokerAction {
        let scope =
            BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, DESTINATION)
                .expect("scope");
        let request =
            BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope).expect("request");
        self.authorizer
            .authorize(&self.authorization, &request)
            .expect("authorize")
    }
}

fn approval_input() -> ApprovalInput {
    ApprovalInput::try_new([("title", "Revoke connector")], br#"{"body":"exact"}"#)
        .expect("approval input")
}

fn approved_action(
    fixture: &Fixture,
    revocations: Arc<dyn RevocationChecker>,
) -> tahiti_broker::ApprovedBrokerAction {
    let action = fixture.action();
    let input = approval_input();
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        revocations,
    )
    .expect("ledger");
    ledger
        .issue(ApprovalGrant::for_action(GRANT, &action, &input, NOW_MS + 5_000, 1).expect("grant"))
        .expect("issue");
    ledger.consume(action, GRANT, &input).expect("consume")
}

struct FakeResolver {
    calls: AtomicUsize,
    on_resolve: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl FakeResolver {
    fn new(on_resolve: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            on_resolve,
        }
    }
}

impl OAuthTokenResolver for FakeResolver {
    fn resolve(
        &self,
        _credential: &CredentialReference,
        _connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Some(callback) = &self.on_resolve {
            callback();
        }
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
        _invocation: &ConnectorInvocation,
        _token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        ConnectorOutput::try_new([("status", "created")])
    }
}

fn executor(
    fixture: &Fixture,
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
) -> BrokerExecutor<FakeResolver, FakeConnector, FakeClock> {
    BrokerExecutor::new(
        resolver,
        connector,
        ResponseProjection::try_new(["status"]).expect("projection"),
        fixture.clock.clone(),
    )
    .expect("executor")
}

#[test]
fn connector_revocation_denies_the_next_action_and_survives_restart() {
    let fixture = Fixture::new();
    let store = MemoryRevocationStateStore::new();
    let audit = Arc::new(MemoryRevocationAuditSink::new());
    let registry = Arc::new(
        RevocationRegistry::open(store.clone(), fixture.clock.clone(), audit.clone())
            .expect("registry"),
    );
    let approved = approved_action(&fixture, registry.clone());
    registry.revoke_connector("github").expect("revoke");

    let resolver = Arc::new(FakeResolver::new(None));
    let connector = Arc::new(FakeConnector::default());
    let error = executor(&fixture, resolver.clone(), connector.clone())
        .execute(approved, &BrokerCancellationToken::new())
        .expect_err("revoked connector");
    assert_eq!(error.code(), BrokerExecutionErrorCode::Revoked);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    assert_eq!(resolver.calls.load(Ordering::Acquire), 0);
    assert_eq!(connector.calls.load(Ordering::Acquire), 0);

    let reopened =
        RevocationRegistry::open(store, fixture.clock.clone(), audit.clone()).expect("reopen");
    let error = reopened.check(GRANT, "github").expect_err("still revoked");
    assert_eq!(error.code(), RevocationErrorCode::Revoked);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    let events = audit.events().expect("events");
    assert!(events.iter().any(|event| {
        event.decision() == RevocationAuditDecision::Revoked
            && event.target_kind() == RevocationTargetKind::Connector
    }));
    assert!(events.iter().any(|event| {
        event.decision() == RevocationAuditDecision::Denied
            && event.target_kind() == RevocationTargetKind::Connector
    }));
}

#[test]
fn revoked_grant_is_denied_before_consumption_and_cannot_be_replayed() {
    let fixture = Fixture::new();
    let registry = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("registry"),
    );
    let action = fixture.action();
    let input = approval_input();
    let approval_audit = Arc::new(MemoryApprovalAuditSink::new());
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        approval_audit.clone(),
        registry.clone(),
    )
    .expect("ledger");
    ledger
        .issue(ApprovalGrant::for_action(GRANT, &action, &input, NOW_MS + 5_000, 1).expect("grant"))
        .expect("issue");
    registry.revoke_grant(GRANT).expect("revoke grant");

    for _attempt in 0..2 {
        let error = ledger
            .consume(fixture.action(), GRANT, &input)
            .expect_err("revoked grant");
        assert_eq!(error.code(), ApprovalErrorCode::Denied);
    }
    assert!(
        approval_audit
            .events()
            .expect("events")
            .iter()
            .all(|event| { event.denial_reason() == Some(ApprovalDenialReason::Revoked) })
    );
}

#[test]
fn revocation_during_token_resolution_blocks_a_cached_token_before_dispatch() {
    let fixture = Fixture::new();
    let registry = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("registry"),
    );
    let approved = approved_action(&fixture, registry.clone());
    let callback_registry = registry.clone();
    let callback = Arc::new(move || {
        callback_registry
            .revoke_connector("github")
            .expect("revoke during resolution");
    });
    let resolver = Arc::new(FakeResolver::new(Some(callback)));
    let connector = Arc::new(FakeConnector::default());

    let error = executor(&fixture, resolver.clone(), connector.clone())
        .execute(approved, &BrokerCancellationToken::new())
        .expect_err("cached token cannot bypass revocation");
    assert_eq!(error.code(), BrokerExecutionErrorCode::Revoked);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    assert_eq!(resolver.calls.load(Ordering::Acquire), 1);
    assert_eq!(connector.calls.load(Ordering::Acquire), 0);
}

#[derive(Clone, Default)]
struct FailingStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
    unavailable: Arc<AtomicBool>,
}

impl RevocationStateStore for FailingStore {
    fn load(&self) -> Result<Option<Vec<u8>>, RevocationStoreError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(RevocationStoreError::unavailable());
        }
        Ok(self.state.lock().expect("state").clone())
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, RevocationStoreError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(RevocationStoreError::unavailable());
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
fn transient_revocation_outage_does_not_consume_the_grant_and_is_safe_to_retry() {
    let fixture = Fixture::new();
    let store = FailingStore::default();
    let registry = Arc::new(
        RevocationRegistry::open(
            store.clone(),
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("registry"),
    );
    let action = fixture.action();
    let input = approval_input();
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        fixture.clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        registry,
    )
    .expect("ledger");
    ledger
        .issue(ApprovalGrant::for_action(GRANT, &action, &input, NOW_MS + 5_000, 1).expect("grant"))
        .expect("issue");

    store.unavailable.store(true, Ordering::Release);
    let error = ledger
        .consume(fixture.action(), GRANT, &input)
        .expect_err("revocation outage");
    assert_eq!(error.code(), ApprovalErrorCode::RevocationUnavailable);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    store.unavailable.store(false, Ordering::Release);
    ledger
        .consume(fixture.action(), GRANT, &input)
        .expect("safe retry consumes once");
}

#[test]
fn revocation_dependency_outage_is_retry_safe_and_never_resolves_credentials() {
    let fixture = Fixture::new();
    let store = FailingStore::default();
    let registry = Arc::new(
        RevocationRegistry::open(
            store.clone(),
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("registry"),
    );
    let approved = approved_action(&fixture, registry);
    store.unavailable.store(true, Ordering::Release);
    let resolver = Arc::new(FakeResolver::new(None));
    let connector = Arc::new(FakeConnector::default());

    let error = executor(&fixture, resolver.clone(), connector.clone())
        .execute(approved, &BrokerCancellationToken::new())
        .expect_err("revocation outage");
    assert_eq!(
        error.code(),
        BrokerExecutionErrorCode::RevocationUnavailable
    );
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    assert_eq!(resolver.calls.load(Ordering::Acquire), 0);
    assert_eq!(connector.calls.load(Ordering::Acquire), 0);
}

struct FailingAudit;

impl RevocationAuditSink for FailingAudit {
    fn record(&self, _event: &RevocationAuditEvent) -> Result<(), RevocationAuditError> {
        Err(RevocationAuditError::unavailable())
    }
}

#[test]
fn audit_failure_burns_revocation_and_denies_without_dispatch() {
    let fixture = Fixture::new();
    let store = MemoryRevocationStateStore::new();
    let normal = Arc::new(
        RevocationRegistry::open(
            store.clone(),
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("normal registry"),
    );
    let approved = approved_action(&fixture, normal);
    let failing = Arc::new(
        RevocationRegistry::open(store.clone(), fixture.clock.clone(), Arc::new(FailingAudit))
            .expect("registry"),
    );
    let error = failing
        .revoke_connector("github")
        .expect_err("audit failure");
    assert_eq!(error.code(), RevocationErrorCode::AuditUnavailable);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);

    let reopened = Arc::new(
        RevocationRegistry::open(
            store,
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("reopen"),
    );
    assert_eq!(
        reopened
            .check(GRANT, "github")
            .expect_err("revocation persisted")
            .code(),
        RevocationErrorCode::Revoked
    );
    let resolver = Arc::new(FakeResolver::new(None));
    let connector = Arc::new(FakeConnector::default());
    let error = executor(&fixture, resolver.clone(), connector.clone())
        .execute(approved, &BrokerCancellationToken::new())
        .expect_err("persisted revocation");
    assert_eq!(error.code(), BrokerExecutionErrorCode::Revoked);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    assert_eq!(resolver.calls.load(Ordering::Acquire), 0);
    assert_eq!(connector.calls.load(Ordering::Acquire), 0);
}

struct ToggleAudit {
    unavailable: Arc<AtomicBool>,
}

impl RevocationAuditSink for ToggleAudit {
    fn record(&self, _event: &RevocationAuditEvent) -> Result<(), RevocationAuditError> {
        if self.unavailable.load(Ordering::Acquire) {
            Err(RevocationAuditError::unavailable())
        } else {
            Ok(())
        }
    }
}

#[test]
fn audit_outage_during_a_clean_check_fails_closed_before_token_resolution() {
    let fixture = Fixture::new();
    let unavailable = Arc::new(AtomicBool::new(false));
    let registry = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            fixture.clock.clone(),
            Arc::new(ToggleAudit {
                unavailable: unavailable.clone(),
            }),
        )
        .expect("registry"),
    );
    let approved = approved_action(&fixture, registry);
    unavailable.store(true, Ordering::Release);
    let resolver = Arc::new(FakeResolver::new(None));
    let connector = Arc::new(FakeConnector::default());

    let error = executor(&fixture, resolver.clone(), connector.clone())
        .execute(approved, &BrokerCancellationToken::new())
        .expect_err("audit outage");
    assert_eq!(
        error.code(),
        BrokerExecutionErrorCode::RevocationUnavailable
    );
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    assert_eq!(resolver.calls.load(Ordering::Acquire), 0);
    assert_eq!(connector.calls.load(Ordering::Acquire), 0);
}

#[test]
fn revocation_inputs_state_and_observable_surfaces_are_bounded_and_redacted() {
    let fixture = Fixture::new();
    let audit = Arc::new(MemoryRevocationAuditSink::new());
    let registry = RevocationRegistry::open(
        MemoryRevocationStateStore::new(),
        fixture.clock,
        audit.clone(),
    )
    .expect("registry");
    assert!(registry.revoke_connector("../github").is_err());
    assert!(registry.revoke_grant("grant_secret").is_err());
    assert_eq!(
        format!("{registry:?}"),
        "RevocationRegistry { redacted: true }"
    );

    let error = registry
        .check("grant_secret", "github")
        .expect_err("invalid input");
    assert_eq!(error.code(), RevocationErrorCode::InvalidInput);
    assert!(!error.to_string().contains("grant_secret"));
    assert_eq!(format!("{error:?}"), "RevocationError { redacted: true }");

    registry.revoke_connector("github").expect("revoke");
    let event = audit.events().expect("events").pop().expect("event");
    assert_eq!(
        format!("{event:?}"),
        "RevocationAuditEvent { redacted: true }"
    );
}

#[test]
fn malformed_unknown_and_oversized_persisted_state_fails_closed() {
    let fixture = Fixture::new();
    for bytes in [
        br#"{"version":1,"revoked_connectors":[],"revoked_grants":[],"unknown":true}"#.to_vec(),
        vec![b'x'; 131_073],
    ] {
        let store = FailingStore::default();
        *store.state.lock().expect("state") = Some(bytes);
        let error = RevocationRegistry::open(
            store,
            fixture.clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect_err("invalid persisted state");
        assert_eq!(error.code(), RevocationErrorCode::Configuration);
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    }
}
