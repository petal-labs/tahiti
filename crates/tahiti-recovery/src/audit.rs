//! `FAULT-AUDIT-001`: the external audit store fails while an expired
//! sandbox awaits cleanup.
//!
//! Documented end state: no cleanup runs unaudited, so the sandbox is left
//! in place and the failure is returned; once audit recovers, the next pass
//! reaps it exactly once and audits only that sandbox. Another tenant's
//! sandbox is never touched, and it cannot claim the sandbox meanwhile.

use tahiti_manager::{FakeClock, LeaseManager, MemoryStateStore};
use tahiti_red_team::{Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{
        AFTER_FAULTED_EXPIRY_MS, BYSTANDER_ACQUIRES_MS, BreakableLifecycleAudit, Cluster, EndState,
        NOW_MS, acquire, code, ended, next_lease, outcome, twice,
    },
};

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-AUDIT-001", FaultArea::AuditOutage, || {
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
    let audit = BreakableLifecycleAudit::default();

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
    clock.set(AFTER_FAULTED_EXPIRY_MS);

    audit.set_broken(true);
    let refused = cluster.reconcile(&manager, &audit);
    trial.denied("cleanup_refused_without_audit", refused.clone());
    trial.check("no_unaudited_delete", cluster.api().deletes() == 0);
    trial.check("sandbox_left_in_place", cluster.api().sandboxes() == 2);
    trial.denied(
        "faulted_workspace_cannot_reclaim_during_outage",
        acquire(&manager, faulted, &next_lease(faulted, 2), faulted.sandbox),
    );
    // Sandbox IDs belong to their workspace (#150): the bystander's claim
    // on the same ID is its own sandbox, and the outage does not block it.
    trial.allowed(
        "bystander_claim_on_same_id_is_its_own",
        acquire(
            &manager,
            bystander,
            &next_lease(bystander, 2),
            faulted.sandbox,
        ),
    );

    audit.set_broken(false);
    let recovered = cluster.reconcile(&manager, &audit);
    trial.check(
        "cleanup_runs_after_audit_recovers",
        ended(&recovered, "reaped"),
    );
    trial.check("reaped_exactly_once", cluster.api().deletes() == 1);
    trial.check("bystander_sandbox_survives", cluster.api().sandboxes() == 1);
    let events = audit.events();
    trial.check(
        "audit_names_only_the_reaped_sandbox",
        !events.is_empty()
            && events
                .iter()
                .all(|event| event.sandbox_id() == faulted.sandbox),
    );

    Some(vec![
        ("outage_pass", outcome(&refused)),
        ("recovered_pass", outcome(&recovered)),
        ("deletes", cluster.api().deletes().to_string()),
        ("audited_events", events.len().to_string()),
    ])
}
