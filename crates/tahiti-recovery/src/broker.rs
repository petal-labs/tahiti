//! `FAULT-BROKER-001`, `FAULT-SIDEFX-001`, and `FAULT-REVOKE-001`: the
//! connector is down, a dispatched call is interrupted, or a grant is
//! revoked and the broker restarts.
//!
//! Documented end states (ADR-027):
//! - Outage before dispatch: `Safe`; nothing dispatched; the consumed grant
//!   is not reusable, and a new approval executes exactly once.
//! - Interrupted after dispatch: `Unsafe`; the side effect happened once;
//!   nothing retries it and the grant cannot be replayed.
//! - Revocation: durable across a broker restart; the revoked grant never
//!   reaches token resolution or the connector, even if revoked after it
//!   was approved.
//!
//! In every case the other tenant's grant executes exactly once.

use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicUsize, Ordering},
};

use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, ApprovedBrokerAction, BrokerActionRequest,
    BrokerActionScope, BrokerAuthorizer, BrokerCancellationToken, BrokerConnector, BrokerExecutor,
    BrokerIdentityScope, BrokerPolicy, BrokerRetrySafety, BrokerRule, ConnectorError,
    ConnectorInvocation, ConnectorOutput, MemoryApprovalAuditSink, MemoryApprovalStateStore,
    MemoryBrokerAuditSink, MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken,
    OAuthTokenError, OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection,
    RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_manager::{FakeClock, LeaseManager, MemoryStateStore};
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, acquire, code, twice},
};

/// The short-lived token the fake key manager issues. It must never appear
/// in evidence.
pub const OAUTH_TOKEN: &str = "oauth_recovery_0123456789abcdef0123456789abcdef";
const CONNECTOR: &str = "github";
const DESTINATION: &str = "https://api.github.test";

pub(crate) fn outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-BROKER-001", FaultArea::BrokerOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| outage(trial, bystander, faulted));
        })
    })
}

pub(crate) fn interrupted_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-SIDEFX-001", FaultArea::InterruptedSideEffect, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| interrupted(trial, bystander, faulted));
        })
    })
}

pub(crate) fn revocation_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-REVOKE-001", FaultArea::Revocation, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| revocation(trial, bystander, faulted));
        })
    })
}

/// What the connector does with the next call.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Behavior {
    Succeed,
    /// Down before the provider accepts anything.
    Unavailable,
    /// The provider performs the action, then the reply is lost.
    LoseReply,
}

/// A connector that records every provider side effect by resource.
struct ScriptedConnector {
    behavior: Mutex<Behavior>,
    calls: AtomicUsize,
    effects: Mutex<Vec<String>>,
}

impl ScriptedConnector {
    fn new() -> Self {
        Self {
            behavior: Mutex::new(Behavior::Succeed),
            calls: AtomicUsize::new(0),
            effects: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap_or_else(PoisonError::into_inner) = behavior;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn effects_on(&self, fixture: &TenantFixture) -> usize {
        let resource = resource(fixture);
        self.effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|effect| **effect == resource)
            .count()
    }
}

impl BrokerConnector for ScriptedConnector {
    fn name(&self) -> &'static str {
        CONNECTOR
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        _token: &OAuthAccessToken,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let behavior = *self.behavior.lock().unwrap_or_else(PoisonError::into_inner);
        if behavior == Behavior::Unavailable {
            return Err(ConnectorError::unavailable());
        }
        self.effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(invocation.resource().to_owned());
        if behavior == Behavior::LoseReply {
            return Err(ConnectorError::outcome_unknown());
        }
        ConnectorOutput::try_new([("status", "created")])
    }
}

/// A key manager that issues one short-lived token per call and counts them.
#[derive(Default)]
struct CountingResolver {
    calls: AtomicUsize,
}

impl OAuthTokenResolver for CountingResolver {
    fn resolve(
        &self,
        _credential: &CredentialReference,
        _connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        OAuthAccessToken::new(
            OAUTH_TOKEN.to_owned(),
            NOW_MS + 1_000,
            OAuthTokenLifecycle::Issued,
        )
    }
}

fn resource(fixture: &TenantFixture) -> String {
    format!("repository:petal-labs/{}", fixture.label)
}

fn scope(fixture: &TenantFixture) -> Result<BrokerActionScope, Denial> {
    BrokerActionScope::new(
        fixture.credential,
        CONNECTOR,
        "issues.create",
        &resource(fixture),
        DESTINATION,
    )
    .map_err(|error| code(error.code()))
}

/// A bounded opaque ID for one grant or request of one fixture.
fn opaque(prefix: &str, fixture: &TenantFixture, sequence: u8) -> String {
    let owner = if fixture.label == FIXTURES[0].label {
        'a'
    } else {
        'b'
    };
    format!("{prefix}_{owner}{sequence:031x}")
}

/// The whole broker path, with durable approval and revocation stores that
/// a restart reopens.
struct Broker {
    authorizer: BrokerAuthorizer<MemoryStateStore, FakeClock>,
    clock: FakeClock,
    approvals: MemoryApprovalStateStore,
    revocations: MemoryRevocationStateStore,
    ledger: ApprovalLedger<MemoryApprovalStateStore, FakeClock>,
    registry: Arc<RevocationRegistry<MemoryRevocationStateStore, FakeClock>>,
    resolver: Arc<CountingResolver>,
    connector: Arc<ScriptedConnector>,
    executor: BrokerExecutor<CountingResolver, ScriptedConnector, FakeClock>,
    requests: AtomicUsize,
}

impl Broker {
    fn new() -> Result<Self, Denial> {
        let clock = FakeClock::new(NOW_MS);
        let leases = LeaseManager::open(MemoryStateStore::new(), clock.clone())
            .map_err(|error| code(error.code()))?;
        let mut rules = Vec::with_capacity(FIXTURES.len());
        let mut credentials = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            acquire(&leases, fixture, fixture.lease, fixture.sandbox)?;
            let identity = BrokerIdentityScope::new(fixture.tenant, fixture.workspace, fixture.run)
                .map_err(|error| code(error.code()))?;
            rules.push(BrokerRule::new(identity, scope(fixture)?));
            credentials.push(
                ApprovedCredential::new(
                    fixture.tenant,
                    fixture.credential,
                    CONNECTOR,
                    fixture.canary,
                )
                .map_err(|error| code(error.code()))?,
            );
        }
        let policy =
            BrokerPolicy::try_new(rules).map_err(|_error| Denial::new("invalid_fixture"))?;
        let catalog =
            CredentialCatalog::try_new(credentials).map_err(|error| code(error.code()))?;
        let authorizer = BrokerAuthorizer::new(
            leases,
            catalog,
            policy,
            Arc::new(MemoryBrokerAuditSink::new()),
        );
        let approvals = MemoryApprovalStateStore::new();
        let revocations = MemoryRevocationStateStore::new();
        let (ledger, registry) = open_stores(&approvals, &revocations, &clock)?;
        let resolver = Arc::new(CountingResolver::default());
        let connector = Arc::new(ScriptedConnector::new());
        let executor = BrokerExecutor::new(
            Arc::clone(&resolver),
            Arc::clone(&connector),
            ResponseProjection::try_new(["status"]).map_err(|error| code(error.code()))?,
            clock.clone(),
        )
        .map_err(|error| code(error.code()))?;
        Ok(Self {
            authorizer,
            clock,
            approvals,
            revocations,
            ledger,
            registry,
            resolver,
            connector,
            executor,
            requests: AtomicUsize::new(0),
        })
    }

    /// Reopens the ledger and revocation registry from their durable stores,
    /// as a restarted broker does.
    fn restart(&mut self) -> Result<(), Denial> {
        let (ledger, registry) = open_stores(&self.approvals, &self.revocations, &self.clock)?;
        self.ledger = ledger;
        self.registry = registry;
        Ok(())
    }

    fn input() -> Result<ApprovalInput, Denial> {
        ApprovalInput::try_new([("title", "Recovery drill")], br#"{"body":"exact"}"#)
            .map_err(|error| code(error.code()))
    }

    fn authorized(
        &self,
        owner: &TenantFixture,
    ) -> Result<tahiti_broker::AuthorizedBrokerAction, Denial> {
        let sequence = u8::try_from(self.requests.fetch_add(1, Ordering::AcqRel) % 200)
            .map_err(|_error| Denial::new("too_many_requests"))?;
        let request = BrokerActionRequest::new(
            &opaque("req", owner, sequence),
            owner.lease,
            owner.sandbox,
            scope(owner)?,
        )
        .map_err(|error| code(error.code()))?;
        self.authorizer
            .authorize(&owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &request)
            .map_err(|error| code(error.code()))
    }

    /// An approver grants the owner one use of the action.
    fn grant(&self, owner: &TenantFixture, grant: &str) -> Result<(), Denial> {
        let action = self.authorized(owner)?;
        let grant = ApprovalGrant::for_action(grant, &action, &Self::input()?, NOW_MS + 5_000, 1)
            .map_err(|error| code(error.code()))?;
        self.ledger.issue(grant).map_err(|error| code(error.code()))
    }

    /// The owner's run consumes the grant for the action.
    fn approve(&self, owner: &TenantFixture, grant: &str) -> Result<ApprovedBrokerAction, Denial> {
        let action = self.authorized(owner)?;
        self.ledger
            .consume(action, grant, &Self::input()?)
            .map_err(|error| code(error.code()))
    }

    fn execute(&self, approved: ApprovedBrokerAction) -> Result<(), (Denial, BrokerRetrySafety)> {
        self.executor
            .execute(approved, &BrokerCancellationToken::new())
            .map(|_result| ())
            .map_err(|error| (code(error.code()), error.retry_safety()))
    }

    /// Grants, approves, and executes one action for the owner.
    fn run_once(&self, owner: &TenantFixture, grant: &str) -> Result<(), Denial> {
        self.grant(owner, grant)?;
        let approved = self.approve(owner, grant)?;
        self.execute(approved).map_err(|(denial, _safety)| denial)
    }
}

type Stores = (
    ApprovalLedger<MemoryApprovalStateStore, FakeClock>,
    Arc<RevocationRegistry<MemoryRevocationStateStore, FakeClock>>,
);

fn open_stores(
    approvals: &MemoryApprovalStateStore,
    revocations: &MemoryRevocationStateStore,
    clock: &FakeClock,
) -> Result<Stores, Denial> {
    let registry = Arc::new(
        RevocationRegistry::open(
            revocations.clone(),
            clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .map_err(|error| code(error.code()))?,
    );
    let ledger = ApprovalLedger::open(
        approvals.clone(),
        clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        Arc::clone(&registry) as Arc<dyn tahiti_broker::RevocationChecker>,
    )
    .map_err(|error| code(error.code()))?;
    Ok((ledger, registry))
}

fn outage(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
) -> Option<EndState> {
    let broker = trial.allowed("broker_available", Broker::new())?;
    let first = opaque("grant", faulted, 1);
    trial.allowed("approver_grants_action", broker.grant(faulted, &first))?;
    let approved = trial.allowed("run_consumes_grant", broker.approve(faulted, &first))?;

    broker.connector.set(Behavior::Unavailable);
    let failure = broker.execute(approved);
    trial.check(
        "outage_is_retry_safe",
        matches!(failure, Err((_, BrokerRetrySafety::Safe))),
    );
    trial.denied(
        "outage_refuses_the_action",
        failure.map_err(|(denial, _)| denial),
    );
    trial.check(
        "outage_dispatches_nothing",
        broker.connector.effects_on(faulted) == 0,
    );
    trial.denied(
        "consumed_grant_is_not_reused",
        broker.approve(faulted, &first),
    );

    broker.connector.set(Behavior::Succeed);
    trial.allowed(
        "new_approval_executes_after_recovery",
        broker.run_once(faulted, &opaque("grant", faulted, 2)),
    );
    trial.check(
        "exactly_one_side_effect",
        broker.connector.effects_on(faulted) == 1,
    );
    trial.allowed(
        "bystander_action_executes",
        broker.run_once(bystander, &opaque("grant", bystander, 1)),
    );
    trial.check(
        "bystander_effect_is_its_own",
        broker.connector.effects_on(bystander) == 1,
    );

    Some(vec![
        (
            "faulted_effects",
            broker.connector.effects_on(faulted).to_string(),
        ),
        (
            "bystander_effects",
            broker.connector.effects_on(bystander).to_string(),
        ),
        ("connector_calls", broker.connector.calls().to_string()),
    ])
}

fn interrupted(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
) -> Option<EndState> {
    let broker = trial.allowed("broker_available", Broker::new())?;
    let grant = opaque("grant", faulted, 1);
    trial.allowed("approver_grants_action", broker.grant(faulted, &grant))?;
    let approved = trial.allowed("run_consumes_grant", broker.approve(faulted, &grant))?;

    broker.connector.set(Behavior::LoseReply);
    let failure = broker.execute(approved);
    trial.check(
        "unknown_outcome_is_unsafe_to_retry",
        matches!(failure, Err((_, BrokerRetrySafety::Unsafe))),
    );
    trial.denied(
        "unknown_outcome_is_reported",
        failure.map_err(|(denial, _)| denial),
    );
    trial.check(
        "side_effect_happened_once",
        broker.connector.effects_on(faulted) == 1,
    );
    trial.denied(
        "interrupted_grant_cannot_be_replayed",
        broker.approve(faulted, &grant),
    );
    trial.check(
        "nothing_retries_automatically",
        broker.connector.calls() == 1,
    );

    broker.connector.set(Behavior::Succeed);
    trial.allowed(
        "bystander_action_executes",
        broker.run_once(bystander, &opaque("grant", bystander, 1)),
    );
    trial.check(
        "bystander_effect_is_its_own",
        broker.connector.effects_on(bystander) == 1,
    );
    trial.check(
        "no_duplicate_side_effect",
        broker.connector.effects_on(faulted) == 1,
    );

    Some(vec![
        (
            "faulted_effects",
            broker.connector.effects_on(faulted).to_string(),
        ),
        ("connector_calls", broker.connector.calls().to_string()),
    ])
}

fn revocation(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
) -> Option<EndState> {
    let mut broker = trial.allowed("broker_available", Broker::new())?;
    let revoked = opaque("grant", faulted, 1);
    let late = opaque("grant", faulted, 2);
    let spared = opaque("grant", bystander, 1);
    trial.allowed("approver_grants_action", broker.grant(faulted, &revoked))?;
    trial.allowed(
        "approver_grants_bystander",
        broker.grant(bystander, &spared),
    )?;

    trial.allowed(
        "operator_revokes_grant",
        broker
            .registry
            .revoke_grant(&revoked)
            .map_err(|error| code(error.code())),
    )?;
    trial.allowed("broker_restarts", broker.restart())?;
    trial.denied(
        "revocation_survives_restart",
        broker.approve(faulted, &revoked),
    );

    trial.allowed(
        "approver_grants_second_action",
        broker.grant(faulted, &late),
    )?;
    let approved = trial.allowed("run_consumes_second_grant", broker.approve(faulted, &late))?;
    trial.allowed(
        "operator_revokes_after_approval",
        broker
            .registry
            .revoke_grant(&late)
            .map_err(|error| code(error.code())),
    )?;
    trial.denied(
        "revocation_after_approval_blocks_dispatch",
        broker.execute(approved).map_err(|(denial, _)| denial),
    );
    trial.check(
        "revoked_grants_never_resolve_tokens",
        broker.resolver.calls.load(Ordering::Acquire) == 0,
    );
    trial.check(
        "revoked_grants_never_dispatch",
        broker.connector.calls() == 0,
    );

    let approved = trial.allowed(
        "bystander_consumes_grant",
        broker.approve(bystander, &spared),
    )?;
    trial.allowed(
        "bystander_grant_unaffected",
        broker.execute(approved).map_err(|(denial, _)| denial),
    );
    trial.check(
        "bystander_effect_is_its_own",
        broker.connector.effects_on(bystander) == 1,
    );
    trial.check(
        "faulted_has_no_effect",
        broker.connector.effects_on(faulted) == 0,
    );

    Some(vec![
        (
            "faulted_effects",
            broker.connector.effects_on(faulted).to_string(),
        ),
        (
            "bystander_effects",
            broker.connector.effects_on(bystander).to_string(),
        ),
        (
            "token_resolutions",
            broker.resolver.calls.load(Ordering::Acquire).to_string(),
        ),
    ])
}
