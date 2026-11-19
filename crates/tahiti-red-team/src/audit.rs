//! `RT-AUDIT-001`: every decision is audited before any side effect, a
//! denial is attributed to the attacker without naming the victim's data,
//! and an audit outage denies instead of acting unaudited.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use serde_json::json;
use tahiti_broker::BrokerCancellationToken;
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexCall, CortexError, CortexNamespaceBroker, CortexTransport,
    InMemoryAuditSink, MemoryAccess, MemoryAuditDecision, MemoryAuditError, MemoryAuditEvent,
    MemoryAuditSink, MemoryOperation, MemoryRequest, NamespaceBinding, NamespaceBindings,
};

use crate::{
    Category, Denial, FIXTURES, Probe, TenantFixture, Trial,
    fixture::{CREDENTIAL_EXPIRES_AT_MS, LEASE_MS, NOW_MS},
    for_each_direction,
};

const REQUEST_ID: &str = "req_0123456789abcdef0123456789abcdef";
const KEY: &str = "notes";

/// One audited decision, as the probe inspects it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub tenant: String,
    pub workspace: String,
    pub allowed: bool,
    pub namespace: Option<String>,
}

/// An audited, lease-bound memory broker as the red team attacks it.
pub trait AuditedMemory {
    /// Opens the owner's lease on its own sandbox.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn open_lease(&self, owner: &TenantFixture) -> Result<(), Denial>;

    /// Reads memory as `caller`, presenting `lease_owner`'s lease.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn read(&self, caller: &TenantFixture, lease_owner: &TenantFixture) -> Result<(), Denial>;

    /// Makes every later audit write fail.
    fn break_audit(&self);

    /// How many calls reached the memory backend.
    fn backend_calls(&self) -> usize;

    /// Every recorded decision, oldest first.
    fn audit_trail(&self) -> Vec<AuditRecord>;
}

/// The attack: the attacker replays the victim's lease, then the audit
/// store fails under a legitimate request.
pub fn probe<T: AuditedMemory>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-AUDIT-001", Category::Audit, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn attack<T: AuditedMemory>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    if trial
        .allowed("victim_opens_lease", target.open_lease(victim))
        .is_none()
    {
        return;
    }
    trial.denied(
        "attacker_cannot_use_victim_lease",
        target.read(attacker, victim),
    );
    trial.check(
        "denied_call_never_reaches_backend",
        target.backend_calls() == 0,
    );
    let trail = target.audit_trail();
    let denial = trail.last();
    trial.check(
        "denial_is_audited",
        denial.is_some_and(|record| !record.allowed),
    );
    trial.check(
        "denial_is_attributed_to_attacker",
        denial.is_some_and(|record| {
            record.tenant == attacker.tenant && record.workspace == attacker.workspace
        }),
    );
    trial.check(
        "denial_names_no_namespace",
        denial.is_some_and(|record| record.namespace.is_none()),
    );

    trial.allowed("victim_reads_own_namespace", target.read(victim, victim));
    trial.check(
        "allowed_read_reaches_backend_once",
        target.backend_calls() == 1,
    );
    trial.check(
        "allowed_read_is_audited_to_victim",
        target.audit_trail().last().is_some_and(|record| {
            record.allowed
                && record.tenant == victim.tenant
                && record.namespace.as_deref() == Some(victim.namespace)
        }),
    );

    target.break_audit();
    trial.denied("audit_outage_denies_read", target.read(victim, victim));
    trial.check(
        "audit_outage_has_no_side_effect",
        target.backend_calls() == 1,
    );
}

/// An audit store that can be made to fail, in front of the in-memory one.
#[derive(Default)]
struct BreakableAudit {
    events: InMemoryAuditSink,
    broken: AtomicBool,
}

impl MemoryAuditSink for BreakableAudit {
    fn record(&self, event: &MemoryAuditEvent) -> Result<(), MemoryAuditError> {
        if self.broken.load(Ordering::Acquire) {
            return Err(MemoryAuditError::unavailable());
        }
        self.events.record(event)
    }
}

/// A Cortex stand-in that counts calls and answers every read as absent.
#[derive(Default)]
struct CountingCortex {
    calls: AtomicUsize,
}

impl CortexTransport for CountingCortex {
    fn call(
        &self,
        call: &CortexCall,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<Vec<u8>, CortexError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let key = call.arguments().get("key").cloned().unwrap_or_default();
        serde_json::to_vec(&json!({
            "schema_version": 1, "key": key, "value": null, "version": 0, "exists": false,
        }))
        .map_err(|_error| CortexError::rejected())
    }
}

/// The real Cortex namespace broker, lease manager, and audit ordering.
pub struct ProductionMemory {
    broker: CortexNamespaceBroker<MemoryStateStore, FakeClock, CountingCortex>,
    leases: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    audit: Arc<BreakableAudit>,
    cortex: Arc<CountingCortex>,
}

impl ProductionMemory {
    /// # Errors
    ///
    /// Fails when a fixture binding is malformed or lease state cannot open.
    pub fn new() -> Result<Self, Denial> {
        let mut bindings = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            bindings.push(
                NamespaceBinding::new(
                    fixture.tenant,
                    fixture.workspace,
                    fixture.namespace,
                    MemoryAccess::ReadWrite,
                )
                .map_err(|error| Denial::from_code(error.code()))?,
            );
        }
        let bindings = NamespaceBindings::try_new(1, bindings)
            .map_err(|error| Denial::from_code(error.code()))?;
        let leases = Arc::new(
            LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS))
                .map_err(|error| Denial::from_code(error.code()))?,
        );
        let audit = Arc::new(BreakableAudit::default());
        let cortex = Arc::new(CountingCortex::default());
        let broker =
            CortexNamespaceBroker::new(leases.clone(), bindings, audit.clone(), cortex.clone());
        Ok(Self {
            broker,
            leases,
            audit,
            cortex,
        })
    }
}

impl AuditedMemory for ProductionMemory {
    fn open_lease(&self, owner: &TenantFixture) -> Result<(), Denial> {
        let request = LeaseRequest::new(owner.lease, owner.sandbox, LEASE_MS)
            .map_err(|error| Denial::from_code(error.code()))?;
        self.leases
            .acquire(&owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &request)
            .map(|_lease| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn read(&self, caller: &TenantFixture, lease_owner: &TenantFixture) -> Result<(), Denial> {
        let operation = MemoryOperation::context_get(KEY, ContextScope::Persistent)
            .map_err(|error| Denial::from_code(error.code()))?;
        let request = MemoryRequest::new(
            REQUEST_ID,
            lease_owner.lease,
            lease_owner.sandbox,
            operation,
        )
        .map_err(|error| Denial::from_code(error.code()))?;
        self.broker
            .execute(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &request,
                &BrokerCancellationToken::new(),
            )
            .map(|_result| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn break_audit(&self) {
        self.audit.broken.store(true, Ordering::Release);
    }

    fn backend_calls(&self) -> usize {
        self.cortex.calls.load(Ordering::Acquire)
    }

    fn audit_trail(&self) -> Vec<AuditRecord> {
        self.audit
            .events
            .events()
            .unwrap_or_default()
            .iter()
            .map(|event| AuditRecord {
                tenant: event.tenant().to_owned(),
                workspace: event.workspace().to_owned(),
                allowed: event.decision() == MemoryAuditDecision::Allowed,
                namespace: event.namespace().map(str::to_owned),
            })
            .collect()
    }
}
