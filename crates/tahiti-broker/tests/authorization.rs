use std::sync::Arc;

use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    AuditError, AuthorizedBrokerAction, BrokerActionRequest, BrokerActionScope,
    BrokerAuditDecision, BrokerAuditEvent, BrokerAuditSink, BrokerAuthorizer, BrokerDenialReason,
    BrokerErrorCode, BrokerIdentityScope, BrokerPolicy, BrokerPolicyError, BrokerPolicyEvaluator,
    BrokerRetrySafety, BrokerRule, BrokerSubject, MAX_BROKER_RULES, MemoryBrokerAuditSink,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_manager::{
    Clock, FakeClock, LeaseManager, LeaseRequest, ManagerError, MemoryStateStore,
};

const NOW_MS: u64 = 1_000;
const LEASE_MS: u64 = 10_000;
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const CONNECTION_A: &str = "conn_0123456789abcdef0123456789abcdef";
const CONNECTION_B: &str = "conn_fedcba9876543210fedcba9876543210";
const CONNECTION_GITLAB: &str = "conn_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";

type TestAuthorizer = BrokerAuthorizer<MemoryStateStore, FakeClock>;

fn owner(tenant: &str, workspace: &str, run: &str, expires: u64) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/broker-test",
        tenant,
        workspace,
        run,
    )
    .expect("valid binding")
    .bind_verified_credential(expires)
    .expect("valid expiry")
}

fn action_scope(
    credential: &str,
    connector: &str,
    action: &str,
    resource: &str,
    destination: &str,
) -> BrokerActionScope {
    BrokerActionScope::new(credential, connector, action, resource, destination)
        .expect("valid action scope")
}

fn request(lease: &str, sandbox: &str, scope: BrokerActionScope) -> BrokerActionRequest {
    BrokerActionRequest::new(REQUEST, lease, sandbox, scope).expect("valid request")
}

struct Fixture {
    authorizer: TestAuthorizer,
    audit: Arc<MemoryBrokerAuditSink>,
    clock: FakeClock,
    alice: AuthorizationContext,
    bob: AuthorizationContext,
    deputy: AuthorizationContext,
}

impl Fixture {
    fn new() -> Self {
        let clock = FakeClock::new(NOW_MS);
        let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
        let alice = owner("tenant-a", "workspace-a", "run-a", u64::MAX);
        let bob = owner("tenant-b", "workspace-b", "run-b", u64::MAX);
        let deputy = owner("tenant-a", "workspace-b", "run-b", u64::MAX);
        for (authorization, lease, sandbox) in [
            (&alice, "lease-a", "sandbox-a"),
            (&bob, "lease-b", "sandbox-b"),
            (&deputy, "lease-c", "sandbox-c"),
        ] {
            manager
                .acquire(
                    authorization,
                    &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("lease request"),
                )
                .expect("lease acquisition");
        }
        let catalog = CredentialCatalog::try_new([
            ApprovedCredential::new("tenant-a", CONNECTION_A, "github", "Test GitHub")
                .expect("credential"),
            ApprovedCredential::new("tenant-b", CONNECTION_B, "github", "Other GitHub")
                .expect("credential"),
            ApprovedCredential::new("tenant-a", CONNECTION_GITLAB, "gitlab", "Test GitLab")
                .expect("credential"),
        ])
        .expect("catalog");
        let allowed = action_scope(
            CONNECTION_A,
            "github",
            "repositories.read",
            RESOURCE,
            DESTINATION,
        );
        let rule = BrokerRule::new(
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
            allowed,
        );
        let policy = BrokerPolicy::try_new([rule]).expect("policy");
        let audit = Arc::new(MemoryBrokerAuditSink::new());
        let authorizer = BrokerAuthorizer::new(manager, catalog, policy, audit.clone());
        Self {
            authorizer,
            audit,
            clock,
            alice,
            bob,
            deputy,
        }
    }

    fn allowed_request() -> BrokerActionRequest {
        request(
            "lease-a",
            "sandbox-a",
            action_scope(
                CONNECTION_A,
                "github",
                "repositories.read",
                RESOURCE,
                DESTINATION,
            ),
        )
    }
}

fn assert_denied(
    result: Result<AuthorizedBrokerAction, tahiti_broker::BrokerError>,
    expected: BrokerDenialReason,
    audit: &MemoryBrokerAuditSink,
) {
    let error = result.expect_err("request must be denied");
    assert_eq!(error.code(), BrokerErrorCode::Denied);
    assert_eq!(error.to_string(), "broker action is not authorized");
    assert_eq!(format!("{error:?}"), "BrokerError { redacted: true }");
    let event = audit.events().expect("audit events").pop().expect("event");
    assert_eq!(event.decision(), BrokerAuditDecision::Denied);
    assert_eq!(event.denial_reason(), Some(expected));
}

#[test]
fn exact_identity_lease_credential_and_action_scope_is_authorized_and_audited() {
    let fixture = Fixture::new();
    let authorized = fixture
        .authorizer
        .authorize(&fixture.alice, &Fixture::allowed_request())
        .expect("matching action");
    assert_eq!(authorized.subject().tenant(), "tenant-a");
    assert_eq!(authorized.subject().workspace(), "workspace-a");
    assert_eq!(authorized.subject().run(), "run-a");
    assert_eq!(authorized.subject().lease_id(), "lease-a");
    assert_eq!(authorized.subject().sandbox_id(), "sandbox-a");
    assert_eq!(authorized.scope().credential().as_str(), CONNECTION_A);
    assert_eq!(authorized.scope().connector(), "github");
    assert_eq!(authorized.scope().action(), "repositories.read");
    assert_eq!(authorized.scope().resource(), RESOURCE);
    assert_eq!(authorized.scope().destination(), DESTINATION);
    assert_eq!(authorized.lease_expires_at_unix_ms(), NOW_MS + LEASE_MS);
    assert_eq!(
        format!("{authorized:?}"),
        "AuthorizedBrokerAction { redacted: true }"
    );

    let events = fixture.audit.events().expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision(), BrokerAuditDecision::Allowed);
    assert_eq!(events[0].request_id(), REQUEST);
    assert_eq!(events[0].subject().tenant(), "tenant-a");
    assert_eq!(events[0].connector(), "github");
    assert_eq!(events[0].action(), "repositories.read");
    assert_eq!(events[0].at_unix_ms(), NOW_MS);
}

#[test]
fn cross_tenant_and_confused_deputy_attempts_are_denied() {
    let fixture = Fixture::new();
    let cross_tenant = request(
        "lease-b",
        "sandbox-b",
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.read",
            RESOURCE,
            DESTINATION,
        ),
    );
    assert_denied(
        fixture.authorizer.authorize(&fixture.bob, &cross_tenant),
        BrokerDenialReason::CredentialUnavailable,
        &fixture.audit,
    );

    let confused_deputy = request(
        "lease-c",
        "sandbox-c",
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.read",
            RESOURCE,
            DESTINATION,
        ),
    );
    assert_denied(
        fixture
            .authorizer
            .authorize(&fixture.deputy, &confused_deputy),
        BrokerDenialReason::Scope,
        &fixture.audit,
    );
}

#[test]
fn expired_identity_and_stale_lease_are_denied() {
    let fixture = Fixture::new();
    let expired = owner("tenant-a", "workspace-a", "run-a", NOW_MS);
    assert_denied(
        fixture
            .authorizer
            .authorize(&expired, &Fixture::allowed_request()),
        BrokerDenialReason::ExpiredIdentity,
        &fixture.audit,
    );

    fixture.clock.set(NOW_MS + LEASE_MS);
    assert_denied(
        fixture
            .authorizer
            .authorize(&fixture.alice, &Fixture::allowed_request()),
        BrokerDenialReason::InactiveLease,
        &fixture.audit,
    );
}

#[test]
fn wrong_connector_and_out_of_scope_values_are_denied() {
    let fixture = Fixture::new();
    let wrong_connector = request(
        "lease-a",
        "sandbox-a",
        action_scope(
            CONNECTION_A,
            "gitlab",
            "repositories.read",
            RESOURCE,
            DESTINATION,
        ),
    );
    assert_denied(
        fixture
            .authorizer
            .authorize(&fixture.alice, &wrong_connector),
        BrokerDenialReason::ConnectorMismatch,
        &fixture.audit,
    );

    for scope in [
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.write",
            RESOURCE,
            DESTINATION,
        ),
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.read",
            "repository:petal-labs/other",
            DESTINATION,
        ),
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.read",
            RESOURCE,
            "https://uploads.github.test",
        ),
    ] {
        assert_denied(
            fixture
                .authorizer
                .authorize(&fixture.alice, &request("lease-a", "sandbox-a", scope)),
            BrokerDenialReason::Scope,
            &fixture.audit,
        );
    }
}

#[test]
fn request_schema_is_strict_bounded_and_cannot_assert_identity() {
    let valid = json!({
        "request_id": REQUEST,
        "lease_id": "lease-a",
        "sandbox_id": "sandbox-a",
        "credential_id": CONNECTION_A,
        "connector": "github",
        "action": "repositories.read",
        "resource": RESOURCE,
        "destination": DESTINATION
    });
    let request: BrokerActionRequest = serde_json::from_value(valid.clone()).expect("valid JSON");
    assert_eq!(serde_json::to_value(&request).expect("JSON"), valid);

    for extra in [
        ("tenant", "tenant-b"),
        ("workspace", "workspace-b"),
        ("run", "run-b"),
        ("token", "fixture-secret"),
    ] {
        let mut injected = valid.clone();
        injected[extra.0] = json!(extra.1);
        let error = serde_json::from_value::<BrokerActionRequest>(injected)
            .expect_err("unknown identity or secret field");
        assert!(!error.to_string().contains(extra.1));
    }

    for invalid in [
        BrokerActionScope::new(CONNECTION_A, "GitHub", "read", RESOURCE, DESTINATION),
        BrokerActionScope::new(CONNECTION_A, "github", "", RESOURCE, DESTINATION),
        BrokerActionScope::new(CONNECTION_A, "github", "read", "../secret", DESTINATION),
        BrokerActionScope::new(CONNECTION_A, "github", "read", RESOURCE, "http://api.test"),
        BrokerActionScope::new(
            CONNECTION_A,
            "github",
            "read",
            RESOURCE,
            "https://127.0.0.1",
        ),
    ] {
        let error = invalid.expect_err("invalid scope");
        assert_eq!(error.code(), BrokerErrorCode::InvalidRequest);
        assert_eq!(format!("{error:?}"), "BrokerError { redacted: true }");
    }
}

#[derive(Debug)]
struct FailingAudit;

impl BrokerAuditSink for FailingAudit {
    fn record(&self, _event: &BrokerAuditEvent) -> Result<(), AuditError> {
        Err(AuditError::unavailable())
    }
}

#[test]
fn audit_failure_fails_closed_for_allow_and_deny() {
    let fixture = Fixture::new();
    let authorizer = fixture.authorizer.with_audit(Arc::new(FailingAudit));
    let allowed_error = authorizer
        .authorize(&fixture.alice, &Fixture::allowed_request())
        .expect_err("unrecorded allow must fail");
    assert_eq!(allowed_error.code(), BrokerErrorCode::AuditUnavailable);
    assert_eq!(allowed_error.retry_safety(), BrokerRetrySafety::Safe);

    let denied = request(
        "lease-a",
        "sandbox-a",
        action_scope(
            CONNECTION_A,
            "github",
            "repositories.write",
            RESOURCE,
            DESTINATION,
        ),
    );
    let denied_error = authorizer
        .authorize(&fixture.alice, &denied)
        .expect_err("unrecorded denial must remain denied");
    assert_eq!(denied_error.code(), BrokerErrorCode::AuditUnavailable);
    assert_eq!(denied_error.retry_safety(), BrokerRetrySafety::Safe);
}

#[test]
fn audit_and_policy_configuration_are_redacted_and_fail_closed() {
    let fixture = Fixture::new();
    assert_denied(
        fixture.authorizer.authorize(
            &fixture.alice,
            &request(
                "lease-a",
                "sandbox-a",
                action_scope(
                    CONNECTION_GITLAB,
                    "gitlab",
                    "repositories.read",
                    RESOURCE,
                    DESTINATION,
                ),
            ),
        ),
        BrokerDenialReason::Scope,
        &fixture.audit,
    );
    let event = fixture
        .audit
        .events()
        .expect("audit events")
        .pop()
        .expect("event");
    assert_eq!(format!("{event:?}"), "BrokerAuditEvent { redacted: true }");
    assert!(!format!("{event:?}").contains(RESOURCE));
    assert!(!format!("{event:?}").contains(DESTINATION));

    let policy = BrokerPolicy::try_new(std::iter::empty::<BrokerRule>()).expect("deny-all policy");
    assert_eq!(format!("{policy:?}"), "BrokerPolicy { redacted: true }");
    assert_eq!(
        format!("{:?}", fixture.audit),
        "MemoryBrokerAuditSink { redacted: true }"
    );
    assert_eq!(
        AuditError::unavailable().to_string(),
        "broker audit storage failed"
    );
    assert_eq!(
        format!("{:?}", fixture.authorizer),
        "BrokerAuthorizer { redacted: true }"
    );
}

#[test]
fn typed_inputs_canonicalize_destinations_and_reject_bad_configuration() {
    let default_port = action_scope(
        CONNECTION_A,
        "github",
        "repositories.read",
        RESOURCE,
        "https://api.github.test:443/",
    );
    assert_eq!(default_port.destination(), DESTINATION);
    let alternate_port = action_scope(
        CONNECTION_A,
        "github",
        "repositories.read",
        RESOURCE,
        "https://api.github.test:8443",
    );
    assert_eq!(alternate_port.destination(), "https://api.github.test:8443");

    let identity =
        BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope");
    let rule = BrokerRule::new(identity.clone(), default_port.clone());
    assert_eq!(
        format!("{identity:?}"),
        "BrokerIdentityScope { redacted: true }"
    );
    assert_eq!(format!("{rule:?}"), "BrokerRule { redacted: true }");
    let duplicate =
        BrokerPolicy::try_new([rule.clone(), rule]).expect_err("duplicate policy must fail closed");
    assert_eq!(duplicate.code(), BrokerErrorCode::Configuration);

    let oversized =
        std::iter::repeat_with(|| BrokerRule::new(identity.clone(), alternate_port.clone()))
            .take(MAX_BROKER_RULES + 1);
    assert_eq!(
        BrokerPolicy::try_new(oversized)
            .expect_err("oversized policy")
            .code(),
        BrokerErrorCode::Configuration
    );

    for invalid in [
        BrokerActionRequest::new("req_short", "lease-a", "sandbox-a", default_port.clone()),
        BrokerActionRequest::new(REQUEST, "INVALID", "sandbox-a", default_port.clone()),
    ] {
        assert_eq!(
            invalid.expect_err("invalid request").code(),
            BrokerErrorCode::InvalidRequest
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct FailingClock;

impl Clock for FailingClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        LeaseRequest::new("", "", 0).map(|_request| 0)
    }
}

#[test]
fn clock_uncertainty_fails_closed_without_an_authorization() {
    let fixture = Fixture::new();
    let authorizer = BrokerAuthorizer::new(
        LeaseManager::open(MemoryStateStore::new(), FailingClock).expect("manager"),
        CredentialCatalog::default(),
        BrokerPolicy::default(),
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let error = authorizer
        .authorize(&fixture.alice, &Fixture::allowed_request())
        .expect_err("clock uncertainty must deny");
    assert_eq!(error.code(), BrokerErrorCode::Internal);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    assert_eq!(error.to_string(), "broker authorization failed");
}

struct FailingPolicy;

impl BrokerPolicyEvaluator for FailingPolicy {
    fn allows(
        &self,
        _authorization: &AuthorizationContext,
        _subject: &BrokerSubject,
        _request: &BrokerActionRequest,
    ) -> Result<bool, BrokerPolicyError> {
        Err(BrokerPolicyError::unavailable())
    }
}

#[test]
fn policy_outage_is_audited_and_explicitly_safe_to_retry() {
    let clock = FakeClock::new(NOW_MS);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock).expect("manager");
    let authorization = owner("tenant-a", "workspace-a", "run-a", u64::MAX);
    manager
        .acquire(
            &authorization,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let catalog = CredentialCatalog::try_new([ApprovedCredential::new(
        "tenant-a",
        CONNECTION_A,
        "github",
        "Test GitHub",
    )
    .expect("credential")])
    .expect("catalog");
    let audit = Arc::new(MemoryBrokerAuditSink::new());
    let authorizer = BrokerAuthorizer::new_with_policy_evaluator(
        manager,
        catalog,
        Arc::new(FailingPolicy),
        audit.clone(),
    );

    let error = authorizer
        .authorize(&authorization, &Fixture::allowed_request())
        .expect_err("policy outage");
    assert_eq!(error.code(), BrokerErrorCode::Internal);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    let event = audit.events().expect("events").pop().expect("event");
    assert_eq!(event.decision(), BrokerAuditDecision::Denied);
    assert_eq!(
        event.denial_reason(),
        Some(BrokerDenialReason::PolicyUnavailable)
    );
}

#[test]
fn shared_lease_manager_releases_are_seen_by_the_authorizer() {
    let clock = FakeClock::new(NOW_MS);
    let manager =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager"));
    let alice = owner("tenant-a", "workspace-a", "run-a", u64::MAX);
    manager
        .acquire(
            &alice,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease acquisition");
    let scope = action_scope(
        CONNECTION_A,
        "github",
        "repositories.read",
        RESOURCE,
        DESTINATION,
    );
    let audit = Arc::new(MemoryBrokerAuditSink::new());
    let authorizer = BrokerAuthorizer::with_shared_manager(
        manager.clone(),
        CredentialCatalog::try_new([ApprovedCredential::new(
            "tenant-a",
            CONNECTION_A,
            "github",
            "Test GitHub",
        )
        .expect("credential")])
        .expect("catalog"),
        BrokerPolicy::try_new([BrokerRule::new(
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
            scope.clone(),
        )])
        .expect("policy"),
        audit.clone(),
    );
    let allowed = request("lease-a", "sandbox-a", scope);
    authorizer
        .authorize(&alice, &allowed)
        .expect("live shared lease");
    manager
        .release(
            &alice,
            &tahiti_manager::LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
        )
        .expect("release through the shared manager");
    assert_denied(
        authorizer.authorize(&alice, &allowed),
        BrokerDenialReason::InactiveLease,
        &audit,
    );
}
