//! `FAULT-MANAGER-001`: the manager crashes with leases held, and again in
//! the middle of cleanup.
//!
//! Documented end state: committed lease state survives each crash; a
//! cleanup interrupted by a failed delete resumes on restart and reaps the
//! sandbox exactly once; completed cleanup stays complete across a further
//! restart. Another tenant cannot claim the sandbox at any point, and its
//! own sandbox and lease survive.

use std::path::Path;

use tahiti_manager::{CleanupOutcome, FakeClock, FileStateStore, LeaseManager};
use tahiti_red_team::{Denial, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{
        AFTER_FAULTED_EXPIRY_MS, BYSTANDER_ACQUIRES_MS, BreakableLifecycleAudit, Cluster, EndState,
        NOW_MS, StateDirectory, acquire, code, ended, next_lease, outcome, twice, verify,
    },
};

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-MANAGER-001", FaultArea::ManagerCrash, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| run(trial, bystander, faulted));
        })
    })
}

fn open(
    state: &Path,
    clock: &FakeClock,
) -> Result<LeaseManager<FileStateStore, FakeClock>, Denial> {
    let store = FileStateStore::open(state).map_err(|error| code(error.code()))?;
    LeaseManager::open(store, clock.clone()).map_err(|error| code(error.code()))
}

fn run(trial: &mut Trial, bystander: &TenantFixture, faulted: &TenantFixture) -> Option<EndState> {
    let directory = trial.allowed("state_directory_available", StateDirectory::create())?;
    let state = directory.state_file();
    let cluster = trial.allowed("cluster_available", Cluster::new())?;
    let clock = FakeClock::new(NOW_MS);
    let audit = BreakableLifecycleAudit::default();

    {
        let manager = trial.allowed("manager_opens", open(&state, &clock))?;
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
        // First crash: the manager process dies with both leases held.
    }

    let manager = trial.allowed("manager_restarts", open(&state, &clock))?;
    trial.allowed(
        "lease_survives_crash",
        verify(&manager, faulted, faulted.lease, faulted.sandbox),
    );
    trial.denied(
        "faulted_workspace_cannot_reclaim_after_restart",
        acquire(&manager, faulted, &next_lease(faulted, 2), faulted.sandbox),
    );
    // Sandbox IDs belong to their workspace (#150): the bystander's claim
    // on the same ID is its own sandbox.
    trial.allowed(
        "bystander_claim_on_same_id_is_its_own",
        acquire(
            &manager,
            bystander,
            &next_lease(bystander, 2),
            faulted.sandbox,
        ),
    );

    clock.set(AFTER_FAULTED_EXPIRY_MS);
    cluster.api().fail_deletes(1);
    let interrupted = cluster.reconcile(&manager, &audit);
    trial.denied("interrupted_cleanup_reports_failure", interrupted.clone());
    trial.check(
        "failed_delete_removed_nothing",
        cluster.api().deletes() == 0,
    );
    // Second crash: in the middle of cleanup, after the failed attempt was
    // committed.
    drop(manager);

    let manager = trial.allowed("manager_restarts_mid_cleanup", open(&state, &clock))?;
    trial.denied(
        "faulted_workspace_cannot_reclaim_mid_cleanup",
        acquire(&manager, faulted, &next_lease(faulted, 2), faulted.sandbox),
    );
    let resumed = cluster.reconcile(&manager, &audit);
    trial.check("cleanup_resumes_after_restart", ended(&resumed, "reaped"));
    trial.check("reaped_exactly_once", cluster.api().deletes() == 1);
    trial.check("bystander_sandbox_survives", cluster.api().sandboxes() == 1);
    trial.allowed(
        "bystander_lease_survives",
        verify(&manager, bystander, bystander.lease, bystander.sandbox),
    );
    let attempts: Vec<_> = audit
        .events()
        .iter()
        .map(|event| (event.attempt(), event.outcome()))
        .collect();
    trial.check(
        "every_attempt_is_audited",
        attempts
            == [
                (1, CleanupOutcome::Started),
                (1, CleanupOutcome::Failed),
                (2, CleanupOutcome::Started),
                (2, CleanupOutcome::Reaped),
            ],
    );
    drop(manager);

    let manager = trial.allowed("manager_restarts_after_cleanup", open(&state, &clock))?;
    let idle = cluster.reconcile(&manager, &audit);
    trial.check("completed_cleanup_is_durable", ended(&idle, "no_work"));
    trial.check("no_second_delete", cluster.api().deletes() == 1);

    Some(vec![
        ("interrupted_pass", outcome(&interrupted)),
        ("resumed_pass", outcome(&resumed)),
        ("final_pass", outcome(&idle)),
        ("deletes", cluster.api().deletes().to_string()),
        ("sandboxes", cluster.api().sandboxes().to_string()),
        ("audited_attempts", attempts.len().to_string()),
    ])
}
