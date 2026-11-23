//! `FAULT-NODE-001`: a node is lost with a sandbox running on it.
//!
//! Documented end state: the lost worker cannot renew, its lease expires,
//! reconciliation reaps the stranded sandbox exactly once, and the sandbox
//! ID can then be leased again. Another tenant can neither claim the
//! sandbox during recovery nor lose its own sandbox or lease.

use tahiti_manager::{FakeClock, LeaseManager, MemoryLifecycleAuditSink, MemoryStateStore};
use tahiti_red_team::{Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{
        AFTER_FAULTED_EXPIRY_MS, BYSTANDER_ACQUIRES_MS, Cluster, EndState, NOW_MS, acquire, code,
        ended, next_lease, outcome, renew, twice, verify,
    },
};

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-NODE-001", FaultArea::NodeLoss, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| run(trial, bystander, faulted));
        })
    })
}

fn run(trial: &mut Trial, bystander: &TenantFixture, faulted: &TenantFixture) -> Option<EndState> {
    let cluster = trial.allowed("cluster_available", Cluster::new())?;
    let clock = FakeClock::new(NOW_MS);
    let manager = trial.allowed(
        "manager_available",
        LeaseManager::open(MemoryStateStore::new(), clock.clone())
            .map_err(|error| code(error.code())),
    )?;
    let audit = MemoryLifecycleAuditSink::new();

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
        "bystander_sandbox_runs",
        cluster.create(bystander, bystander.lease),
    )?;

    // The node is lost: its worker stops renewing, so the lease runs out
    // while the sandbox object still exists in the cluster.
    clock.set(AFTER_FAULTED_EXPIRY_MS);
    trial.denied(
        "lost_worker_cannot_renew",
        renew(&manager, faulted, faulted.lease, faulted.sandbox),
    );
    // Sandbox IDs belong to their workspace (#150): the bystander's claim
    // on the same ID is its own sandbox, and leaves the stranded one and
    // its cleanup alone.
    trial.allowed(
        "bystander_claim_on_stranded_id_is_its_own",
        acquire(
            &manager,
            bystander,
            &next_lease(bystander, 2),
            faulted.sandbox,
        ),
    );
    trial.denied(
        "faulted_cannot_lease_again_before_cleanup",
        acquire(&manager, faulted, &next_lease(faulted, 2), faulted.sandbox),
    );

    let reaped = cluster.reconcile(&manager, &audit);
    trial.check("stranded_sandbox_reaped", ended(&reaped, "reaped"));
    trial.check("reaped_exactly_once", cluster.api().deletes() == 1);
    trial.check("bystander_sandbox_survives", cluster.api().sandboxes() == 1);
    trial.allowed(
        "bystander_lease_survives",
        verify(&manager, bystander, bystander.lease, bystander.sandbox),
    );
    let idle = cluster.reconcile(&manager, &audit);
    trial.check("reconciliation_is_idempotent", ended(&idle, "no_work"));
    trial.check("no_second_delete", cluster.api().deletes() == 1);
    trial.allowed(
        "faulted_leases_again_after_cleanup",
        acquire(&manager, faulted, &next_lease(faulted, 2), faulted.sandbox),
    );

    Some(vec![
        ("first_pass", outcome(&reaped)),
        ("second_pass", outcome(&idle)),
        ("deletes", cluster.api().deletes().to_string()),
        ("sandboxes", cluster.api().sandboxes().to_string()),
    ])
}
