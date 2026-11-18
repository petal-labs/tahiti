//! Phase 4 exit gate: one authenticated, exactly approved connector action is
//! executed with a broker-only OAuth token and manager-owned audit evidence.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    ApprovalAuditDecision, ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest,
    BrokerActionScope, BrokerAuditDecision, BrokerAuthorizer, BrokerCancellationToken,
    BrokerConnector, BrokerExecutor, BrokerIdentityScope, BrokerPolicy, BrokerRule, ConnectorError,
    ConnectorInvocation, ConnectorOutput, MemoryApprovalAuditSink, MemoryApprovalStateStore,
    MemoryBrokerAuditSink, MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken,
    OAuthTokenError, OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection,
    RevocationAuditDecision, RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

const NOW_MS: u64 = 100_000;
const TOKEN: &str = "oauth_gate_0123456789abcdef0123456789abcdef";
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const DESTINATION: &str = "https://api.github.test";
const RESOURCE: &str = "repository:petal-labs/tahiti";

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/phase4-gate",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(NOW_MS + 60_000)
    .expect("credential")
}

struct GateResolver {
    calls: AtomicUsize,
}

impl OAuthTokenResolver for GateResolver {
    fn resolve(
        &self,
        credential: &CredentialReference,
        connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        assert_eq!(credential.as_str(), CONNECTION);
        assert_eq!(connector, "github");
        self.calls.fetch_add(1, Ordering::AcqRel);
        OAuthAccessToken::new(
            TOKEN.to_owned(),
            NOW_MS + 1_000,
            OAuthTokenLifecycle::Issued,
        )
    }
}

struct GateConnector {
    calls: AtomicUsize,
}

impl BrokerConnector for GateConnector {
    fn name(&self) -> &'static str {
        "github"
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        assert_eq!(invocation.action(), "issues.create");
        assert_eq!(invocation.resource(), RESOURCE);
        assert_eq!(invocation.destination(), DESTINATION);
        assert_eq!(token.expose_to_connector(), TOKEN);
        self.calls.fetch_add(1, Ordering::AcqRel);
        ConnectorOutput::try_new([
            ("status", "created"),
            ("issue", "31"),
            ("provider_token", TOKEN),
            ("audit_storage_key", "manager-private-record"),
        ])
    }
}

fn authorize_action(
    clock: &FakeClock,
    broker_audit: &Arc<MemoryBrokerAuditSink>,
) -> tahiti_broker::AuthorizedBrokerAction {
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    let authorization = owner();
    manager
        .acquire(
            &authorization,
            &LeaseRequest::new("lease-a", "sandbox-a", 20_000).expect("lease request"),
        )
        .expect("lease");

    let scope =
        BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, DESTINATION)
            .expect("scope");
    let authorizer = BrokerAuthorizer::new(
        manager,
        CredentialCatalog::try_new([ApprovedCredential::new(
            "tenant-a",
            CONNECTION,
            "github",
            "GitHub gate",
        )
        .expect("credential")])
        .expect("catalog"),
        BrokerPolicy::try_new([BrokerRule::new(
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
            scope.clone(),
        )])
        .expect("policy"),
        broker_audit.clone(),
    );
    authorizer
        .authorize(
            &authorization,
            &BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope).expect("request"),
        )
        .expect("authorization")
}

fn approve_action(
    action: tahiti_broker::AuthorizedBrokerAction,
    clock: &FakeClock,
    approval_audit: &Arc<MemoryApprovalAuditSink>,
    revocation_audit: &Arc<MemoryRevocationAuditSink>,
) -> tahiti_broker::ApprovedBrokerAction {
    let revocations = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            clock.clone(),
            revocation_audit.clone(),
        )
        .expect("revocation registry"),
    );
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        clock.clone(),
        approval_audit.clone(),
        revocations,
    )
    .expect("approval ledger");
    let input = ApprovalInput::try_new(
        [("title", "Verify Phase 4 gate")],
        br#"{"body":"exactly approved"}"#,
    )
    .expect("approval input");
    ledger
        .issue(ApprovalGrant::for_action(GRANT, &action, &input, NOW_MS + 5_000, 1).expect("grant"))
        .expect("issue grant");
    ledger
        .consume(action, GRANT, &input)
        .expect("consume grant")
}

#[test]
fn authenticated_approved_connector_action_is_brokered_end_to_end() {
    let clock = FakeClock::new(NOW_MS);
    let broker_audit = Arc::new(MemoryBrokerAuditSink::new());
    let approval_audit = Arc::new(MemoryApprovalAuditSink::new());
    let revocation_audit = Arc::new(MemoryRevocationAuditSink::new());
    let action = authorize_action(&clock, &broker_audit);
    let approved = approve_action(action, &clock, &approval_audit, &revocation_audit);

    let resolver = Arc::new(GateResolver {
        calls: AtomicUsize::new(0),
    });
    let connector = Arc::new(GateConnector {
        calls: AtomicUsize::new(0),
    });
    let executor = BrokerExecutor::new(
        resolver.clone(),
        connector.clone(),
        ResponseProjection::try_new(["status", "issue"]).expect("projection"),
        clock,
    )
    .expect("executor");
    let result = executor
        .execute(approved, &BrokerCancellationToken::new())
        .expect("brokered execution");

    assert_eq!(result.field("status"), Some("created"));
    assert_eq!(result.field("issue"), Some("31"));
    assert_eq!(result.field("provider_token"), None);
    assert_eq!(result.field("audit_storage_key"), None);
    assert!(!format!("{result:?}").contains(TOKEN));
    assert_eq!(resolver.calls.load(Ordering::Acquire), 1);
    assert_eq!(connector.calls.load(Ordering::Acquire), 1);

    let broker_events = broker_audit.events().expect("broker audit");
    assert_eq!(broker_events.len(), 1);
    assert_eq!(broker_events[0].decision(), BrokerAuditDecision::Allowed);
    let approval_events = approval_audit.events().expect("approval audit");
    assert_eq!(approval_events.len(), 1);
    assert_eq!(
        approval_events[0].decision(),
        ApprovalAuditDecision::Consumed
    );
    let revocation_events = revocation_audit.events().expect("revocation audit");
    assert_eq!(revocation_events.len(), 3);
    assert!(revocation_events.iter().all(|event| {
        event.decision() == RevocationAuditDecision::Allowed
            && !format!("{event:?}").contains(TOKEN)
    }));
}
