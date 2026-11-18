use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use serde_json::to_string;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, ApprovedBrokerAction, BrokerActionRequest,
    BrokerActionScope, BrokerAuthorizer, BrokerCancellationToken, BrokerConnector,
    BrokerExecutionErrorCode, BrokerExecutor, BrokerIdentityScope, BrokerPolicy, BrokerRetrySafety,
    BrokerRule, ConnectorError, ConnectorInvocation, ConnectorOutput, MAX_OAUTH_TOKEN_LIFETIME_MS,
    MemoryApprovalAuditSink, MemoryApprovalStateStore, MemoryBrokerAuditSink,
    MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken, OAuthTokenError,
    OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection, RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_manager::{
    Clock, FakeClock, LeaseManager, LeaseRequest, ManagerError, MemoryStateStore,
};

const NOW_MS: u64 = 10_000;
const LEASE_MS: u64 = 20_000;
const TOKEN: &str = "oauth_test_0123456789abcdef0123456789abcdef";
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/oauth-test",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential expiry")
}

fn authorized_action(clock: &FakeClock) -> tahiti_broker::AuthorizedBrokerAction {
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    let authorization = owner();
    manager
        .acquire(
            &authorization,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let scope = BrokerActionScope::new(
        CONNECTION,
        "github",
        "repositories.read",
        RESOURCE,
        DESTINATION,
    )
    .expect("scope");
    let policy = BrokerPolicy::try_new([BrokerRule::new(
        BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
        scope.clone(),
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
    let authorizer = BrokerAuthorizer::new(
        manager,
        catalog,
        policy,
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let request =
        BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope).expect("request");
    authorizer
        .authorize(&authorization, &request)
        .expect("authorized action")
}

fn approved_action(
    action: tahiti_broker::AuthorizedBrokerAction,
    clock: &FakeClock,
) -> ApprovedBrokerAction {
    let input =
        ApprovalInput::try_new(std::iter::empty::<(&str, &str)>(), b"").expect("approval input");
    let expires_at = action.lease_expires_at_unix_ms();
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        Arc::new(
            RevocationRegistry::open(
                MemoryRevocationStateStore::new(),
                clock.clone(),
                Arc::new(MemoryRevocationAuditSink::new()),
            )
            .expect("revocation registry"),
        ),
    )
    .expect("approval ledger");
    ledger
        .issue(
            ApprovalGrant::for_action(GRANT, &action, &input, expires_at, 1)
                .expect("approval grant"),
        )
        .expect("issue approval");
    ledger
        .consume(action, GRANT, &input)
        .expect("consume approval")
}

#[derive(Clone, Copy)]
enum ResolverMode {
    Token {
        expires_at: u64,
        lifecycle: OAuthTokenLifecycle,
    },
    Unavailable,
    RefreshFailed,
}

struct FakeResolver {
    mode: ResolverMode,
    calls: AtomicUsize,
}

impl FakeResolver {
    fn new(mode: ResolverMode) -> Self {
        Self {
            mode,
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl OAuthTokenResolver for FakeResolver {
    fn resolve(
        &self,
        credential: &CredentialReference,
        connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        assert_eq!(credential.as_str(), CONNECTION);
        assert_eq!(connector, "github");
        match self.mode {
            ResolverMode::Token {
                expires_at,
                lifecycle,
            } => OAuthAccessToken::new(TOKEN.to_owned(), expires_at, lifecycle),
            ResolverMode::Unavailable => Err(OAuthTokenError::unavailable()),
            ResolverMode::RefreshFailed => Err(OAuthTokenError::refresh_failed()),
        }
    }
}

#[derive(Clone, Copy)]
enum ConnectorMode {
    Success,
    Unavailable,
    Rejected,
    OutcomeUnknown,
    Cancelled,
    InvalidResponse,
    LeakInAllowedField,
}

struct FakeConnector {
    name: &'static str,
    mode: ConnectorMode,
    calls: AtomicUsize,
    observations: Mutex<Vec<(String, OAuthTokenLifecycle)>>,
}

impl FakeConnector {
    fn new(mode: ConnectorMode) -> Self {
        Self {
            name: "github",
            mode,
            calls: AtomicUsize::new(0),
            observations: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn with_name(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }
}

impl BrokerConnector for FakeConnector {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        assert_eq!(invocation.action(), "repositories.read");
        assert_eq!(invocation.resource(), RESOURCE);
        assert_eq!(invocation.destination(), DESTINATION);
        self.observations
            .lock()
            .expect("observations")
            .push((token.expose_to_connector().to_owned(), token.lifecycle()));
        match self.mode {
            ConnectorMode::Success => ConnectorOutput::try_new([
                ("repository", "petal-labs/tahiti"),
                ("status", "ok"),
                ("provider_trace", "private-provider-value"),
                ("provider_token", TOKEN),
            ]),
            ConnectorMode::LeakInAllowedField => {
                ConnectorOutput::try_new([("repository", TOKEN), ("status", "ok")])
            }
            ConnectorMode::Unavailable => Err(ConnectorError::unavailable()),
            ConnectorMode::Rejected => Err(ConnectorError::rejected()),
            ConnectorMode::OutcomeUnknown => Err(ConnectorError::outcome_unknown()),
            ConnectorMode::Cancelled => Err(ConnectorError::cancelled()),
            ConnectorMode::InvalidResponse => Err(ConnectorError::invalid_response()),
        }
    }
}

fn executor(
    clock: FakeClock,
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
) -> BrokerExecutor<FakeResolver, FakeConnector, FakeClock> {
    BrokerExecutor::new(
        resolver,
        connector,
        ResponseProjection::try_new(["repository", "status"]).expect("projection"),
        clock,
    )
    .expect("executor")
}

#[test]
fn authorized_connector_receives_short_lived_token_and_guest_gets_projection_only() {
    let clock = FakeClock::new(NOW_MS);
    let action = approved_action(authorized_action(&clock), &clock);
    let resolver = Arc::new(FakeResolver::new(ResolverMode::Token {
        expires_at: NOW_MS + 5_000,
        lifecycle: OAuthTokenLifecycle::Refreshed,
    }));
    let connector = Arc::new(FakeConnector::new(ConnectorMode::Success));
    let result = executor(clock, resolver.clone(), connector.clone())
        .execute(action, &BrokerCancellationToken::new())
        .expect("connector call");

    assert_eq!(result.field("repository"), Some("petal-labs/tahiti"));
    assert_eq!(result.field("status"), Some("ok"));
    assert_eq!(result.field("provider_trace"), None);
    assert_eq!(result.field("provider_token"), None);
    assert_eq!(resolver.calls(), 1);
    assert_eq!(connector.calls(), 1);
    let observations = connector.observations.lock().expect("observations");
    assert_eq!(
        observations.as_slice(),
        &[(TOKEN.to_owned(), OAuthTokenLifecycle::Refreshed)]
    );
}

#[test]
fn guest_observable_results_errors_debug_and_process_surfaces_never_reveal_token() {
    let clock = FakeClock::new(NOW_MS);
    let raw_action = authorized_action(&clock);
    let action_snapshot = format!("{raw_action:?}");
    let action = approved_action(raw_action, &clock);
    let resolver = Arc::new(FakeResolver::new(ResolverMode::Token {
        expires_at: NOW_MS + 5_000,
        lifecycle: OAuthTokenLifecycle::Issued,
    }));
    let connector = Arc::new(FakeConnector::new(ConnectorMode::Success));
    let result = executor(clock, resolver, connector)
        .execute(action, &BrokerCancellationToken::new())
        .expect("connector call");
    let serialized = to_string(&result).expect("serialize result");
    let snapshots = [
        serialized,
        format!("{result:?}"),
        action_snapshot,
        std::env::args().collect::<Vec<_>>().join("\n"),
        std::env::vars()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n"),
    ];
    for surface in snapshots {
        assert!(
            !surface.contains(TOKEN),
            "token leaked to guest-observable snapshot"
        );
    }

    let leaking_connector = Arc::new(FakeConnector::new(ConnectorMode::LeakInAllowedField));
    let error = executor(
        FakeClock::new(NOW_MS),
        Arc::new(FakeResolver::new(ResolverMode::Token {
            expires_at: NOW_MS + 5_000,
            lifecycle: OAuthTokenLifecycle::Issued,
        })),
        leaking_connector,
    )
    .execute(
        {
            let clock = FakeClock::new(NOW_MS);
            approved_action(authorized_action(&clock), &clock)
        },
        &BrokerCancellationToken::new(),
    )
    .expect_err("selected token material must be rejected");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ResponseRejected);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Unsafe);
    assert!(!error.to_string().contains(TOKEN));
    assert!(!format!("{error:?}").contains(TOKEN));
}

#[test]
fn token_expiry_lifetime_and_refresh_failure_are_explicit_and_never_call_connector() {
    for (mode, code) in [
        (
            ResolverMode::Token {
                expires_at: NOW_MS,
                lifecycle: OAuthTokenLifecycle::Issued,
            },
            BrokerExecutionErrorCode::TokenInvalid,
        ),
        (
            ResolverMode::Token {
                expires_at: NOW_MS + MAX_OAUTH_TOKEN_LIFETIME_MS + 1,
                lifecycle: OAuthTokenLifecycle::Issued,
            },
            BrokerExecutionErrorCode::TokenInvalid,
        ),
        (
            ResolverMode::Token {
                expires_at: NOW_MS + LEASE_MS + 1,
                lifecycle: OAuthTokenLifecycle::Issued,
            },
            BrokerExecutionErrorCode::TokenInvalid,
        ),
        (
            ResolverMode::Unavailable,
            BrokerExecutionErrorCode::CredentialUnavailable,
        ),
        (
            ResolverMode::RefreshFailed,
            BrokerExecutionErrorCode::CredentialRefreshFailed,
        ),
    ] {
        let clock = FakeClock::new(NOW_MS);
        let action = approved_action(authorized_action(&clock), &clock);
        let connector = Arc::new(FakeConnector::new(ConnectorMode::Success));
        let error = executor(clock, Arc::new(FakeResolver::new(mode)), connector.clone())
            .execute(action, &BrokerCancellationToken::new())
            .expect_err("credential failure");
        assert_eq!(error.code(), code);
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
        assert_eq!(connector.calls(), 0);
        assert!(!error.to_string().contains(TOKEN));
    }
}

#[test]
fn cancellation_and_expired_authorization_stop_before_privileged_side_effects() {
    let clock = FakeClock::new(NOW_MS);
    let action = approved_action(authorized_action(&clock), &clock);
    let resolver = Arc::new(FakeResolver::new(ResolverMode::Token {
        expires_at: NOW_MS + 5_000,
        lifecycle: OAuthTokenLifecycle::Issued,
    }));
    let connector = Arc::new(FakeConnector::new(ConnectorMode::Success));
    let cancellation = BrokerCancellationToken::new();
    cancellation.cancel();
    let error = executor(clock.clone(), resolver.clone(), connector.clone())
        .execute(action, &cancellation)
        .expect_err("cancelled");
    assert_eq!(error.code(), BrokerExecutionErrorCode::Cancelled);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    assert_eq!(resolver.calls(), 0);
    assert_eq!(connector.calls(), 0);

    let expired_action = approved_action(authorized_action(&clock), &clock);
    clock.set(NOW_MS + LEASE_MS);
    let error = executor(clock, resolver.clone(), connector.clone())
        .execute(expired_action, &BrokerCancellationToken::new())
        .expect_err("authorization expired");
    assert_eq!(error.code(), BrokerExecutionErrorCode::AuthorizationExpired);
    assert_eq!(resolver.calls(), 0);
    assert_eq!(connector.calls(), 0);
}

#[test]
fn connector_retry_and_partial_failure_outcomes_are_explicit_without_automatic_retry() {
    for (mode, code, retry) in [
        (
            ConnectorMode::Unavailable,
            BrokerExecutionErrorCode::ConnectorUnavailable,
            BrokerRetrySafety::Safe,
        ),
        (
            ConnectorMode::Rejected,
            BrokerExecutionErrorCode::ConnectorRejected,
            BrokerRetrySafety::Never,
        ),
        (
            ConnectorMode::OutcomeUnknown,
            BrokerExecutionErrorCode::ConnectorOutcomeUnknown,
            BrokerRetrySafety::Unsafe,
        ),
        (
            ConnectorMode::Cancelled,
            BrokerExecutionErrorCode::ConnectorOutcomeUnknown,
            BrokerRetrySafety::Unsafe,
        ),
        (
            ConnectorMode::InvalidResponse,
            BrokerExecutionErrorCode::ResponseRejected,
            BrokerRetrySafety::Unsafe,
        ),
    ] {
        let clock = FakeClock::new(NOW_MS);
        let action = approved_action(authorized_action(&clock), &clock);
        let connector = Arc::new(FakeConnector::new(mode));
        let error = executor(
            clock,
            Arc::new(FakeResolver::new(ResolverMode::Token {
                expires_at: NOW_MS + 5_000,
                lifecycle: OAuthTokenLifecycle::Issued,
            })),
            connector.clone(),
        )
        .execute(action, &BrokerCancellationToken::new())
        .expect_err("connector failure");
        assert_eq!(error.code(), code);
        assert_eq!(error.retry_safety(), retry);
        assert_eq!(connector.calls(), 1, "broker must not retry automatically");
    }
}

struct FailingClock;

impl Clock for FailingClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        Err(LeaseRequest::new("", "sandbox", 1).expect_err("invalid request"))
    }
}

#[test]
fn clock_and_connector_routing_uncertainty_fail_before_token_resolution() {
    let approval_clock = FakeClock::new(NOW_MS);
    let action = approved_action(authorized_action(&approval_clock), &approval_clock);
    let resolver = Arc::new(FakeResolver::new(ResolverMode::Token {
        expires_at: NOW_MS + 5_000,
        lifecycle: OAuthTokenLifecycle::Issued,
    }));
    let connector = Arc::new(FakeConnector::new(ConnectorMode::Success));
    let failing_clock = BrokerExecutor::new(
        resolver.clone(),
        connector.clone(),
        ResponseProjection::try_new(["status"]).expect("projection"),
        FailingClock,
    )
    .expect("executor");
    let error = failing_clock
        .execute(action, &BrokerCancellationToken::new())
        .expect_err("clock failure");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ClockUnavailable);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);

    let wrong_connector = Arc::new(FakeConnector::new(ConnectorMode::Success).with_name("gitlab"));
    let action = approved_action(authorized_action(&approval_clock), &approval_clock);
    let error = executor(
        FakeClock::new(NOW_MS),
        resolver.clone(),
        wrong_connector.clone(),
    )
    .execute(action, &BrokerCancellationToken::new())
    .expect_err("connector mismatch");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ConnectorUnavailable);
    assert_eq!(resolver.calls(), 0);
    assert_eq!(wrong_connector.calls(), 0);

    let invalid_connector =
        Arc::new(FakeConnector::new(ConnectorMode::Success).with_name("../github"));
    assert!(
        BrokerExecutor::new(
            resolver,
            invalid_connector,
            ResponseProjection::try_new(["status"]).expect("projection"),
            FakeClock::new(NOW_MS),
        )
        .is_err()
    );
}

#[test]
fn token_projection_and_connector_output_inputs_are_bounded_and_redacted() {
    assert!(
        OAuthAccessToken::new("short".to_owned(), NOW_MS + 1, OAuthTokenLifecycle::Issued,)
            .is_err()
    );
    assert!(
        OAuthAccessToken::new(
            "contains whitespace token".to_owned(),
            NOW_MS + 1,
            OAuthTokenLifecycle::Issued,
        )
        .is_err()
    );
    assert!(ResponseProjection::try_new(["status", "status"]).is_err());
    assert!(ResponseProjection::try_new(["../secret"]).is_err());
    assert!(ConnectorOutput::try_new([("bad/key", "value")]).is_err());
    assert!(ConnectorOutput::try_new([("status", "\u{0000}")]).is_err());

    let token = OAuthAccessToken::new(TOKEN.to_owned(), NOW_MS + 1, OAuthTokenLifecycle::Issued)
        .expect("token");
    let output = ConnectorOutput::try_new([("status", "ok")]).expect("output");
    assert_eq!(format!("{token:?}"), "OAuthAccessToken { redacted: true }");
    assert_eq!(format!("{output:?}"), "ConnectorOutput { redacted: true }");
}
