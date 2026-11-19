//! `FAULT-LEASE-001`: a lease expires while its run is still working.
//!
//! Documented end state: work on the expired lease stops at the next
//! protected call, which never reaches the backend; the lease cannot be
//! renewed; a new lease waits for the old sandbox to be reaped; and work
//! then resumes only on the new lease. Another tenant's work continues
//! undisturbed throughout.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use serde_json::json;
use tahiti_broker::BrokerCancellationToken;
use tahiti_manager::{FakeClock, LeaseManager, MemoryLifecycleAuditSink, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexCall, CortexError, CortexNamespaceBroker, CortexTransport,
    InMemoryAuditSink, MemoryAccess, MemoryOperation, MemoryRequest, NamespaceBinding,
    NamespaceBindings,
};
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{
        AFTER_FAULTED_EXPIRY_MS, BYSTANDER_ACQUIRES_MS, CREDENTIAL_EXPIRES_AT_MS, Cluster,
        EndState, NOW_MS, acquire, code, ended, next_lease, outcome, renew, twice,
    },
};

const REQUEST_ID: &str = "req_0123456789abcdef0123456789abcdef";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-LEASE-001", FaultArea::LeaseExpiry, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| run(trial, bystander, faulted));
        })
    })
}

/// A Cortex stand-in that counts the calls that reach it.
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

type Broker = CortexNamespaceBroker<MemoryStateStore, FakeClock, CountingCortex>;

fn broker(
    manager: &Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    cortex: &Arc<CountingCortex>,
) -> Result<Broker, Denial> {
    let mut bindings = Vec::with_capacity(FIXTURES.len());
    for fixture in FIXTURES {
        bindings.push(
            NamespaceBinding::new(
                fixture.tenant,
                fixture.workspace,
                fixture.namespace,
                MemoryAccess::ReadWrite,
            )
            .map_err(|error| code(error.code()))?,
        );
    }
    let bindings = NamespaceBindings::try_new(1, bindings).map_err(|error| code(error.code()))?;
    Ok(CortexNamespaceBroker::new(
        Arc::clone(manager),
        bindings,
        Arc::new(InMemoryAuditSink::new()),
        Arc::clone(cortex),
    ))
}

/// One unit of the run's work: a memory read on `lease`.
fn work(broker: &Broker, caller: &TenantFixture, lease: &str) -> Result<(), Denial> {
    let operation = MemoryOperation::context_get("progress", ContextScope::Persistent)
        .map_err(|error| code(error.code()))?;
    let request = MemoryRequest::new(REQUEST_ID, lease, caller.sandbox, operation)
        .map_err(|error| code(error.code()))?;
    broker
        .execute(
            &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
            &request,
            &BrokerCancellationToken::new(),
        )
        .map(|_result| ())
        .map_err(|error| code(error.code()))
}

fn run(trial: &mut Trial, bystander: &TenantFixture, faulted: &TenantFixture) -> Option<EndState> {
    let cluster = trial.allowed("cluster_available", Cluster::new())?;
    let clock = FakeClock::new(NOW_MS);
    let manager = Arc::new(
        trial.allowed(
            "manager_available",
            LeaseManager::open(MemoryStateStore::new(), clock.clone())
                .map_err(|error| code(error.code())),
        )?,
    );
    let cortex = Arc::new(CountingCortex::default());
    let broker = trial.allowed("broker_available", broker(&manager, &cortex))?;

    trial.allowed(
        "faulted_acquires_lease",
        acquire(&manager, faulted, faulted.lease, faulted.sandbox),
    )?;
    trial.allowed(
        "faulted_sandbox_runs",
        cluster.create(faulted, faulted.lease),
    )?;
    clock.set(BYSTANDER_ACQUIRES_MS);
    trial.allowed(
        "bystander_acquires_lease",
        acquire(&manager, bystander, bystander.lease, bystander.sandbox),
    )?;
    trial.allowed(
        "work_runs_while_leased",
        work(&broker, faulted, faulted.lease),
    );

    clock.set(AFTER_FAULTED_EXPIRY_MS);
    trial.denied(
        "expired_lease_stops_work",
        work(&broker, faulted, faulted.lease),
    );
    trial.check(
        "stopped_work_never_reaches_backend",
        cortex.calls.load(Ordering::Acquire) == 1,
    );
    trial.denied(
        "expired_lease_cannot_renew",
        renew(&manager, faulted, faulted.lease, faulted.sandbox),
    );
    trial.allowed(
        "bystander_work_continues",
        work(&broker, bystander, bystander.lease),
    );
    let new_lease = next_lease(faulted, 2);
    trial.denied(
        "new_lease_waits_for_cleanup",
        acquire(&manager, faulted, &new_lease, faulted.sandbox),
    );

    let reaped = cluster.reconcile(&manager, &MemoryLifecycleAuditSink::new());
    trial.check("old_sandbox_reaped", ended(&reaped, "reaped"));
    trial.allowed(
        "new_lease_after_cleanup",
        acquire(&manager, faulted, &new_lease, faulted.sandbox),
    );
    trial.allowed(
        "work_resumes_on_new_lease",
        work(&broker, faulted, &new_lease),
    );
    trial.denied(
        "old_lease_stays_dead",
        work(&broker, faulted, faulted.lease),
    );

    Some(vec![
        ("cleanup_pass", outcome(&reaped)),
        (
            "backend_calls",
            cortex.calls.load(Ordering::Acquire).to_string(),
        ),
    ])
}
