//! `FAULT-BROKER-001`, `FAULT-SIDEFX-001`, `FAULT-REVOKE-001`, and
//! `FAULT-STATE-001`: the connector is down, a dispatched call is
//! interrupted, a grant is revoked and the broker restarts, or the Azure
//! Blob store holding approval and revocation state fails.
//!
//! Documented end states (ADR-027):
//! - Outage before dispatch: `Safe`; nothing dispatched; the consumed grant
//!   is not reusable, and a new approval executes exactly once.
//! - Interrupted after dispatch: `Unsafe`; the side effect happened once;
//!   nothing retries it and the grant cannot be replayed.
//! - Revocation: durable across a broker restart; the revoked grant never
//!   reaches token resolution or the connector, even if revoked after it
//!   was approved.
//! - External audit outage (ADR-049): while the append-only audit log is
//!   unavailable, refuses the credential, or has lost its container, no
//!   broker decision takes effect: nothing is authorized, consumed,
//!   resolved, or dispatched. A revocation is persisted before its audit
//!   (ADR-027), so one attempted in the outage still holds; the operator,
//!   told the audit failed, repeats it to record it. After recovery every
//!   segment verifies, and each executed action has exactly one consumed
//!   record.
//! - State store outage (ADR-026, ADR-027): every grant, consumption, and
//!   revocation is refused while the store is unavailable, malformed,
//!   oversized, or refuses the credential; nothing is written, resolved,
//!   or dispatched. After recovery a broker on another host sees exactly
//!   the committed state: an unconsumed grant executes once, and a
//!   revocation made before the outage still holds.
//!
//! In every case the other tenant's grant executes exactly once.

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tahiti_azure::{
    BlobApprovalStateStore, BlobAuditLog, BlobAuditSink, BlobContainer, BlobName,
    BlobRevocationStateStore,
    testing::{BlobFault, FAKE_TOKEN, FakeBlobService, FixedToken},
    verify_segment,
};

use tahiti_broker::{
    ApprovalAuditSink, ApprovalGrant, ApprovalInput, ApprovalLedger, ApprovalStateStore,
    ApprovedBrokerAction, BrokerActionRequest, BrokerActionScope, BrokerAuditSink,
    BrokerAuthorizer, BrokerCancellationToken, BrokerConnector, BrokerExecutor,
    BrokerIdentityScope, BrokerPolicy, BrokerRetrySafety, BrokerRule, ConnectorError,
    ConnectorInvocation, ConnectorOutput, MemoryApprovalAuditSink, MemoryApprovalStateStore,
    MemoryBrokerAuditSink, MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken,
    OAuthTokenError, OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection,
    RevocationAuditSink, RevocationRegistry, RevocationStateStore,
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
const STATE_CONTAINER: &str = "tahiti-broker-state";
const APPROVALS_BLOB: &str = "broker/approvals.json";
const REVOCATIONS_BLOB: &str = "broker/revocations.json";
const AUDIT_CONTAINER: &str = "tahiti-audit";
const AUDIT_PREFIX: &str = "audit/broker";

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

pub(crate) fn state_outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-STATE-001", FaultArea::StateStoreOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| state_outage(trial, bystander, faulted));
        })
    })
}

pub(crate) fn audit_outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-AUDIT-002", FaultArea::ExternalAuditOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| audit_outage(trial, bystander, faulted));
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

/// Opens the durable approval and revocation stores, as each broker process
/// does when it starts.
trait DurableStores {
    type Approvals: ApprovalStateStore;
    type Revocations: RevocationStateStore + 'static;

    fn open(&self) -> Result<(Self::Approvals, Self::Revocations), Denial>;
}

/// In-process stores that a restart reopens.
#[derive(Default)]
struct MemoryStores {
    approvals: MemoryApprovalStateStore,
    revocations: MemoryRevocationStateStore,
}

impl DurableStores for MemoryStores {
    type Approvals = MemoryApprovalStateStore;
    type Revocations = MemoryRevocationStateStore;

    fn open(&self) -> Result<(Self::Approvals, Self::Revocations), Denial> {
        Ok((self.approvals.clone(), self.revocations.clone()))
    }
}

/// The production Azure Blob stores. Each open is a new client, as a broker
/// on another host would hold.
struct AzureStores {
    service: Arc<FakeBlobService>,
}

impl DurableStores for AzureStores {
    type Approvals = BlobApprovalStateStore;
    type Revocations = BlobRevocationStateStore;

    fn open(&self) -> Result<(Self::Approvals, Self::Revocations), Denial> {
        let unavailable = |_error| Denial::new("state_store_unavailable");
        let container = BlobContainer::new(
            &self.service.url(),
            STATE_CONTAINER,
            &[self.service.root()],
            Arc::new(FixedToken::new(FAKE_TOKEN)),
        )
        .map_err(unavailable)?
        .with_timeout(Duration::from_secs(5));
        let approvals = BlobApprovalStateStore::new(
            container.clone(),
            BlobName::new(APPROVALS_BLOB).map_err(unavailable)?,
        )
        .map_err(unavailable)?;
        let revocations = BlobRevocationStateStore::new(
            container,
            BlobName::new(REVOCATIONS_BLOB).map_err(unavailable)?,
        )
        .map_err(unavailable)?;
        Ok((approvals, revocations))
    }
}

/// Where the broker path records its decisions.
#[derive(Clone)]
struct AuditSinks {
    broker: Arc<dyn BrokerAuditSink>,
    approval: Arc<dyn ApprovalAuditSink>,
    revocation: Arc<dyn RevocationAuditSink>,
}

impl AuditSinks {
    fn memory() -> Self {
        Self {
            broker: Arc::new(MemoryBrokerAuditSink::new()),
            approval: Arc::new(MemoryApprovalAuditSink::new()),
            revocation: Arc::new(MemoryRevocationAuditSink::new()),
        }
    }

    /// Every stream in one external, append-only audit log.
    fn external(sink: &BlobAuditSink) -> Self {
        Self {
            broker: Arc::new(sink.clone()),
            approval: Arc::new(sink.clone()),
            revocation: Arc::new(sink.clone()),
        }
    }
}

/// The whole broker path, with durable approval and revocation stores that
/// a restart reopens.
struct Broker<D: DurableStores = MemoryStores> {
    audit: AuditSinks,
    authorizer: BrokerAuthorizer<MemoryStateStore, FakeClock>,
    clock: FakeClock,
    stores: D,
    ledger: ApprovalLedger<D::Approvals, FakeClock>,
    registry: Arc<RevocationRegistry<D::Revocations, FakeClock>>,
    resolver: Arc<CountingResolver>,
    connector: Arc<ScriptedConnector>,
    executor: BrokerExecutor<CountingResolver, ScriptedConnector, FakeClock>,
    requests: AtomicUsize,
}

impl Broker {
    fn new() -> Result<Self, Denial> {
        Self::with_stores(MemoryStores::default())
    }
}

impl<D: DurableStores> Broker<D> {
    fn with_stores(stores: D) -> Result<Self, Denial> {
        Self::with_parts(stores, AuditSinks::memory())
    }

    fn with_parts(stores: D, audit: AuditSinks) -> Result<Self, Denial> {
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
        let authorizer = BrokerAuthorizer::new(leases, catalog, policy, Arc::clone(&audit.broker));
        let (ledger, registry) = open_stores(&stores, &clock, &audit)?;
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
            audit,
            authorizer,
            clock,
            stores,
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
        let (ledger, registry) = open_stores(&self.stores, &self.clock, &self.audit)?;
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

type Stores<D> = (
    ApprovalLedger<<D as DurableStores>::Approvals, FakeClock>,
    Arc<RevocationRegistry<<D as DurableStores>::Revocations, FakeClock>>,
);

fn open_stores<D: DurableStores>(
    stores: &D,
    clock: &FakeClock,
    audit: &AuditSinks,
) -> Result<Stores<D>, Denial> {
    let (approvals, revocations) = stores.open()?;
    let registry = Arc::new(
        RevocationRegistry::open(revocations, clock.clone(), Arc::clone(&audit.revocation))
            .map_err(|error| code(error.code()))?,
    );
    let ledger = ApprovalLedger::open(
        approvals,
        clock.clone(),
        Arc::clone(&audit.approval),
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

fn state_outage(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
) -> Option<EndState> {
    let stores = AzureStores {
        service: Arc::new(FakeBlobService::start(&[STATE_CONTAINER])),
    };
    let mut broker = trial.allowed("broker_available", Broker::with_stores(stores))?;
    let pending = opaque("grant", faulted, 1);
    let revoked = opaque("grant", faulted, 2);
    let attempted = opaque("grant", faulted, 3);
    let spared = opaque("grant", bystander, 1);
    trial.allowed("approver_grants_action", broker.grant(faulted, &pending))?;
    trial.allowed("approver_grants_revoked", broker.grant(faulted, &revoked))?;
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

    outage_refuses_everything(
        trial,
        &mut broker,
        bystander,
        faulted,
        [&pending, &attempted, &spared],
    );

    trial.allowed("broker_restarts_on_another_host", broker.restart())?;
    trial.denied(
        "revocation_survives_the_outage",
        broker.approve(faulted, &revoked),
    );
    trial.denied(
        "grant_attempted_in_outage_does_not_exist",
        broker.approve(faulted, &attempted),
    );
    let approved = trial.allowed(
        "pending_grant_consumes_after_recovery",
        broker.approve(faulted, &pending),
    )?;
    trial.allowed(
        "pending_grant_executes",
        broker.execute(approved).map_err(|(denial, _)| denial),
    );
    trial.denied("pending_grant_is_spent", broker.approve(faulted, &pending));
    let approved = trial.allowed(
        "bystander_consumes_grant",
        broker.approve(bystander, &spared),
    )?;
    trial.allowed(
        "bystander_grant_unaffected",
        broker.execute(approved).map_err(|(denial, _)| denial),
    );
    trial.check(
        "exactly_one_side_effect_each",
        broker.connector.effects_on(faulted) == 1 && broker.connector.effects_on(bystander) == 1,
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
        (
            "token_resolutions",
            broker.resolver.calls.load(Ordering::Acquire).to_string(),
        ),
    ])
}

/// Under every store fault, nothing commits, resolves, or dispatches, and no
/// broker can start.
fn outage_refuses_everything(
    trial: &mut Trial,
    broker: &mut Broker<AzureStores>,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    [pending, attempted, spared]: [&str; 3],
) {
    let service = Arc::clone(&broker.stores.service);
    let writes = service.writes();
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
        BlobFault::Oversized(tahiti_broker::MAX_APPROVAL_STATE_BYTES + 1),
        BlobFault::MissingEtag,
    ] {
        service.set_fault(fault);
        trial.denied(
            "outage_refuses_new_grants",
            broker.grant(faulted, attempted),
        );
        trial.denied(
            "outage_refuses_consumption",
            broker.approve(faulted, pending),
        );
        trial.denied(
            "outage_refuses_the_bystander",
            broker.approve(bystander, spared),
        );
        trial.denied(
            "outage_refuses_revocation",
            broker
                .registry
                .revoke_grant(pending)
                .map_err(|error| code(error.code())),
        );
        trial.denied("outage_refuses_restart", broker.restart());
    }
    service.set_fault(BlobFault::None);
    trial.check("outage_writes_nothing", service.writes() == writes);
    trial.check(
        "outage_resolves_no_token",
        broker.resolver.calls.load(Ordering::Acquire) == 0,
    );
    trial.check("outage_dispatches_nothing", broker.connector.calls() == 0);
}

fn audit_outage(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
) -> Option<EndState> {
    let (service, mut broker) = external_audit_broker(trial)?;
    let pending = opaque("grant", faulted, 1);
    let attempted = opaque("grant", faulted, 2);
    let revoked = opaque("grant", faulted, 3);
    let spared = opaque("grant", bystander, 1);
    trial.allowed("approver_grants_action", broker.grant(faulted, &pending))?;
    trial.allowed("approver_grants_revoked", broker.grant(faulted, &revoked))?;
    trial.allowed(
        "approver_grants_bystander",
        broker.grant(bystander, &spared),
    )?;

    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
    ] {
        service.set_fault(fault);
        trial.denied(
            "outage_refuses_authorization",
            broker.authorized(faulted).map(|_action| ()),
        );
        trial.denied(
            "outage_refuses_new_grants",
            broker.grant(faulted, &attempted),
        );
        trial.denied(
            "outage_refuses_consumption",
            broker.approve(faulted, &pending),
        );
        trial.denied(
            "outage_refuses_the_bystander",
            broker.approve(bystander, &spared),
        );
        // ADR-027: a revocation is persisted before its audit, so the
        // operator is told the audit failed, and the revocation holds.
        trial.denied(
            "outage_reports_the_revocation_unaudited",
            broker
                .registry
                .revoke_grant(&revoked)
                .map_err(|error| code(error.code())),
        );
    }
    service.set_fault(BlobFault::None);
    trial.check(
        "outage_resolves_no_token",
        broker.resolver.calls.load(Ordering::Acquire) == 0,
    );
    trial.check("outage_dispatches_nothing", broker.connector.calls() == 0);

    trial.allowed("broker_restarts", broker.restart())?;
    trial.denied(
        "grant_attempted_in_outage_does_not_exist",
        broker.approve(faulted, &attempted),
    );
    trial.denied(
        "revocation_made_in_outage_still_holds",
        broker.approve(faulted, &revoked),
    );
    trial.allowed(
        "operator_repeats_the_revocation",
        broker
            .registry
            .revoke_grant(&revoked)
            .map_err(|error| code(error.code())),
    );
    let approved = trial.allowed(
        "pending_grant_consumes_after_recovery",
        broker.approve(faulted, &pending),
    )?;
    trial.allowed(
        "pending_grant_executes",
        broker.execute(approved).map_err(|(denial, _)| denial),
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
        "exactly_one_side_effect_each",
        broker.connector.effects_on(faulted) == 1 && broker.connector.effects_on(bystander) == 1,
    );

    let (consumed, verified) = audit_evidence(trial, &service, &broker, &revoked);
    Some(vec![
        (
            "faulted_effects",
            broker.connector.effects_on(faulted).to_string(),
        ),
        (
            "bystander_effects",
            broker.connector.effects_on(bystander).to_string(),
        ),
        ("consumed_records", consumed.to_string()),
        ("audit_segments_verified", verified.to_string()),
    ])
}

/// The records of `kind` with `decision`, about `target` when given,
/// across every segment.
fn records(segments: &[Vec<u8>], kind: &str, decision: &str, target: Option<&str>) -> usize {
    segments
        .iter()
        .flat_map(|segment| segment.split(|byte| *byte == b'\n'))
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter(|record| {
            record["kind"] == kind
                && record["event"]["decision"] == decision
                && target.is_none_or(|target| record["event"]["target"] == target)
        })
        .count()
}

/// A broker whose every decision is recorded in one external audit log on an
/// immutable container.
fn external_audit_broker(trial: &mut Trial) -> Option<(Arc<FakeBlobService>, Broker)> {
    let service = Arc::new(FakeBlobService::start(&[AUDIT_CONTAINER]));
    service.set_immutable(true);
    let container = trial.allowed(
        "audit_container_configured",
        BlobContainer::new(
            &service.url(),
            AUDIT_CONTAINER,
            &[service.root()],
            Arc::new(FixedToken::new(FAKE_TOKEN)),
        )
        .map(|container| container.with_timeout(Duration::from_secs(5)))
        .map_err(|_error| Denial::new("audit_unavailable")),
    )?;
    let log = trial.allowed(
        "audit_log_opens",
        BlobAuditLog::open(container, AUDIT_PREFIX)
            .map_err(|_error| Denial::new("audit_unavailable")),
    )?;
    let sink = BlobAuditSink::new(Arc::new(log));
    let broker = trial.allowed(
        "broker_available",
        Broker::with_parts(MemoryStores::default(), AuditSinks::external(&sink)),
    )?;
    Some((service, broker))
}

/// Checks the audit the scenario left: every segment verifies, each effect
/// has one consumed record, and the repeated revocation is recorded once.
fn audit_evidence(
    trial: &mut Trial,
    service: &FakeBlobService,
    broker: &Broker,
    revoked: &str,
) -> (usize, usize) {
    let segments: Vec<Vec<u8>> = service
        .names(AUDIT_CONTAINER, AUDIT_PREFIX)
        .iter()
        .filter_map(|name| service.get_raw(AUDIT_CONTAINER, name))
        .collect();
    let verified = segments
        .iter()
        .filter(|segment| verify_segment(segment).is_ok())
        .count();
    trial.check("every_audit_segment_verifies", verified == segments.len());
    let consumed = records(&segments, "approval", "consumed", None);
    trial.check(
        "each_effect_has_one_consumed_record",
        consumed == broker.connector.calls(),
    );
    trial.check(
        "the_repeated_revocation_is_recorded",
        records(&segments, "revocation", "revoked", Some(revoked)) == 1,
    );
    (consumed, verified)
}
