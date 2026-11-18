mod support;

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use tahiti_driver::{
    CancellationToken, DriverError, ReconcileDriver, ReconcileFuture, ReconcileObservation,
    ReconcileTarget,
};
use tahiti_manager::{
    FakeClock, LeaseManager, LeaseRequest, LeaseTarget, ManagerErrorCode, MemoryLifecycleAuditSink,
    MemoryPauseResumeAuditSink, MemoryStateStore, PauseResumeAuditDecision, ReconcileStatus,
    StateStore,
};

use support::authorization_until;

#[test]
fn pause_survives_restart_reclaims_compute_and_requires_fresh_resume_authorization() {
    let store = MemoryStateStore::new();
    let clock = FakeClock::new(1_000);
    let old_owner = authorization_until("tenant-a", "workspace-a", "run-old", 1_500);
    let old_target = target("lease-old", "sandbox-1");
    let pause_audit = MemoryPauseResumeAuditSink::new();
    let cancellation = CancellationToken::new();
    let manager = LeaseManager::open(store.clone(), clock.clone()).expect("open manager");
    manager
        .acquire(
            &old_owner,
            &LeaseRequest::new("lease-old", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire old lease");

    let paused = manager
        .pause(&old_owner, &old_target, &pause_audit, &cancellation)
        .expect("pause");
    assert_eq!(paused.lease_id, "lease-old");
    assert_eq!(
        manager
            .active_lease(&old_owner, &old_target)
            .expect_err("pause revokes the old lease immediately")
            .code(),
        ManagerErrorCode::StaleLease
    );
    assert_eq!(
        manager
            .acquire(
                &old_owner,
                &LeaseRequest::new("lease-bypass", "sandbox-1", 500).expect("request"),
            )
            .expect_err("generic acquisition cannot bypass pause")
            .code(),
        ManagerErrorCode::Conflict
    );
    drop(manager);

    let restarted = LeaseManager::open(store.clone(), clock.clone()).expect("restart manager");
    let fresh_owner = authorization_until("tenant-a", "workspace-a", "run-new", 5_000);
    let resume_request = LeaseRequest::new("lease-new", "sandbox-1", 1_000).expect("resume");
    assert_eq!(
        restarted
            .resume(&fresh_owner, &resume_request, &pause_audit, &cancellation,)
            .expect_err("compute must be reclaimed before resume")
            .code(),
        ManagerErrorCode::Conflict
    );

    let driver = FakeReconcileDriver::present("uid-old");
    let cleanup_audit = MemoryLifecycleAuditSink::new();
    let report = block_on(restarted.reconcile_once(&driver, &cleanup_audit, &cancellation))
        .expect("reclaim paused compute");
    assert_eq!(report.status(), ReconcileStatus::Reaped);
    assert!(!driver.is_present());
    assert_eq!(
        cleanup_audit.events().expect("cleanup audit")[0].reason(),
        tahiti_manager::CleanupReason::PauseRequested
    );
    assert_eq!(
        restarted
            .acquire(
                &fresh_owner,
                &LeaseRequest::new("lease-bypass", "sandbox-1", 500).expect("request"),
            )
            .expect_err("paused compute can resume only through reauthorization")
            .code(),
        ManagerErrorCode::Conflict
    );

    pause_audit.fail();
    assert_eq!(
        restarted
            .resume(&fresh_owner, &resume_request, &pause_audit, &cancellation,)
            .expect_err("resume audit outage")
            .code(),
        ManagerErrorCode::Audit
    );
    pause_audit.recover();
    let foreign = authorization_until("tenant-b", "workspace-b", "run-new", 5_000);
    assert_eq!(
        restarted
            .resume(&foreign, &resume_request, &pause_audit, &cancellation)
            .expect_err("cross-workspace resume")
            .code(),
        ManagerErrorCode::NotFound
    );

    clock.set(1_500);
    assert_eq!(
        restarted
            .resume(&old_owner, &resume_request, &pause_audit, &cancellation,)
            .expect_err("expired authorization cannot resume")
            .code(),
        ManagerErrorCode::ExpiredAuthorization
    );
    let new_lease = restarted
        .resume(&fresh_owner, &resume_request, &pause_audit, &cancellation)
        .expect("resume with fresh authorization");
    assert_eq!(new_lease.lease_id, "lease-new");
    assert_eq!(new_lease.expires_at_unix_ms, 2_500);
    restarted
        .active_lease(&fresh_owner, &target("lease-new", "sandbox-1"))
        .expect("new lease is active");
    assert_eq!(driver.reap_calls(), 1);
}

#[test]
fn concurrent_resumes_produce_exactly_one_active_writer() {
    let store = MemoryStateStore::new();
    let clock = FakeClock::new(2_000);
    let old_owner = authorization_until("tenant-a", "workspace-a", "run-old", 5_000);
    let manager = Arc::new(LeaseManager::open(store, clock).expect("open manager"));
    let audit = Arc::new(MemoryPauseResumeAuditSink::new());
    manager
        .acquire(
            &old_owner,
            &LeaseRequest::new("lease-old", "sandbox-1", 1_000).expect("request"),
        )
        .expect("acquire");
    manager
        .pause(
            &old_owner,
            &target("lease-old", "sandbox-1"),
            audit.as_ref(),
            &CancellationToken::new(),
        )
        .expect("pause");
    block_on(manager.reconcile_once(
        &FakeReconcileDriver::present("uid-old"),
        &MemoryLifecycleAuditSink::new(),
        &CancellationToken::new(),
    ))
    .expect("reclaim");

    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for (run, lease) in [("run-a", "lease-a"), ("run-b", "lease-b")] {
        let manager = Arc::clone(&manager);
        let audit = Arc::clone(&audit);
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            let owner = authorization_until("tenant-a", "workspace-a", run, 5_000);
            let request = LeaseRequest::new(lease, "sandbox-1", 1_000).expect("request");
            barrier.wait();
            manager.resume(&owner, &request, audit.as_ref(), &CancellationToken::new())
        }));
    }
    barrier.wait();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker"))
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .filter(|error| error.code() == ManagerErrorCode::Conflict)
            .count(),
        1
    );
}

#[test]
fn pause_and_resume_retries_are_idempotent_and_audited() {
    let owner = authorization_until("tenant-a", "workspace-a", "run-old", 5_000);
    let fresh = authorization_until("tenant-a", "workspace-a", "run-new", 6_000);
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(3_000)).expect("manager");
    let audit = MemoryPauseResumeAuditSink::new();
    let cancellation = CancellationToken::new();
    let old_target = target("lease-old", "sandbox-1");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-old", "sandbox-1", 1_000).expect("request"),
        )
        .expect("acquire");
    let first_pause = manager
        .pause(&owner, &old_target, &audit, &cancellation)
        .expect("first pause");
    let replayed_pause = manager
        .pause(&owner, &old_target, &audit, &cancellation)
        .expect("pause replay");
    assert_eq!(replayed_pause, first_pause);
    block_on(manager.reconcile_once(
        &FakeReconcileDriver::present("uid-old"),
        &MemoryLifecycleAuditSink::new(),
        &cancellation,
    ))
    .expect("reclaim");

    let request = LeaseRequest::new("lease-new", "sandbox-1", 1_000).expect("request");
    let first_resume = manager
        .resume(&fresh, &request, &audit, &cancellation)
        .expect("first resume");
    let replayed_resume = manager
        .resume(&fresh, &request, &audit, &cancellation)
        .expect("resume replay");
    assert_eq!(replayed_resume, first_resume);

    let events = audit.events().expect("events");
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[0].decision(),
        PauseResumeAuditDecision::PauseAuthorized
    );
    assert_eq!(
        events[2].decision(),
        PauseResumeAuditDecision::ResumeAuthorized
    );
    assert_eq!(events[0].tenant(), "tenant-a");
    assert_eq!(events[0].workspace(), "workspace-a");
    assert_eq!(events[0].sandbox_id(), "sandbox-1");
    assert_eq!(events[0].lease_id(), "lease-old");
    assert_eq!(events[0].recorded_at_unix_ms(), 3_000);
    assert_eq!(
        format!("{:?}", events[0]),
        "PauseResumeAuditEvent { redacted: true }"
    );
}

#[test]
fn audit_cancellation_and_persistence_uncertainty_never_revoke_the_lease() {
    let store = FaultStore::new();
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 8_000);
    let manager = LeaseManager::open(store.clone(), FakeClock::new(4_000)).expect("manager");
    let target = target("lease-old", "sandbox-1");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-old", "sandbox-1", 1_000).expect("request"),
        )
        .expect("acquire");

    let audit = MemoryPauseResumeAuditSink::new();
    audit.fail();
    assert_eq!(
        manager
            .pause(&owner, &target, &audit, &CancellationToken::new())
            .expect_err("audit outage")
            .code(),
        ManagerErrorCode::Audit
    );
    manager
        .active_lease(&owner, &target)
        .expect("audit outage did not revoke lease");
    audit.recover();

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        manager
            .pause(&owner, &target, &audit, &cancelled)
            .expect_err("cancelled")
            .code(),
        ManagerErrorCode::Cancelled
    );
    manager
        .active_lease(&owner, &target)
        .expect("cancellation did not revoke lease");

    store.fail_saves();
    assert_eq!(
        manager
            .pause(&owner, &target, &audit, &CancellationToken::new())
            .expect_err("persistence outage")
            .code(),
        ManagerErrorCode::Persistence
    );
    manager
        .active_lease(&owner, &target)
        .expect("failed persistence did not mutate memory");
}

fn target(lease_id: &str, sandbox_id: &str) -> LeaseTarget {
    LeaseTarget::new(lease_id, sandbox_id).expect("target")
}

#[derive(Clone, Default)]
struct FaultStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
    failing: Arc<AtomicBool>,
}

impl FaultStore {
    fn new() -> Self {
        Self::default()
    }

    fn fail_saves(&self) {
        self.failing.store(true, Ordering::Release);
    }
}

impl StateStore for FaultStore {
    fn load(&self) -> Result<Option<Vec<u8>>, tahiti_manager::ManagerError> {
        self.state
            .lock()
            .map(|state| state.clone())
            .map_err(|_error| tahiti_manager::ManagerError::persistence())
    }

    fn save(&self, state: &[u8]) -> Result<(), tahiti_manager::ManagerError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(tahiti_manager::ManagerError::persistence());
        }
        *self
            .state
            .lock()
            .map_err(|_error| tahiti_manager::ManagerError::persistence())? = Some(state.to_vec());
        Ok(())
    }
}

struct FakeReconcileDriver {
    present: AtomicBool,
    uid: String,
    reap_calls: AtomicUsize,
    last_target: Mutex<Option<ReconcileTarget>>,
}

impl FakeReconcileDriver {
    fn present(uid: &str) -> Self {
        Self {
            present: AtomicBool::new(true),
            uid: uid.to_owned(),
            reap_calls: AtomicUsize::new(0),
            last_target: Mutex::new(None),
        }
    }

    fn is_present(&self) -> bool {
        self.present.load(Ordering::Acquire)
    }

    fn reap_calls(&self) -> usize {
        self.reap_calls.load(Ordering::Acquire)
    }
}

impl ReconcileDriver for FakeReconcileDriver {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move {
            *self
                .last_target
                .lock()
                .map_err(|_error| DriverError::internal())? = Some(target.clone());
            if self.is_present() {
                Ok(Some(ReconcileObservation::new(&self.uid)?))
            } else {
                Ok(None)
            }
        })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            self.reap_calls.fetch_add(1, Ordering::AcqRel);
            self.present.store(false, Ordering::Release);
            Ok(())
        })
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}
