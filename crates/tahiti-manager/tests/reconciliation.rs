mod support;

use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use tahiti_driver::{
    CancellationToken, DriverError, ReconcileDriver, ReconcileFuture, ReconcileObservation,
    ReconcileTarget,
};
use tahiti_manager::{
    AuditSinkError, CleanupOutcome, CleanupReason, FakeClock, FileLifecycleAuditSink,
    FileStateStore, LeaseManager, LeaseRequest, LifecycleAuditEvent, LifecycleAuditSink,
    MAX_RECONCILE_ATTEMPTS, ManagerErrorCode, MemoryLifecycleAuditSink, ReconcileStatus,
};

use support::authorization;

#[test]
fn manager_restart_deterministically_reaps_an_expired_sandbox() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("state.json");
    let clock = FakeClock::new(1_000);
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager = LeaseManager::open(
            FileStateStore::open(&state_path).expect("state lock"),
            clock.clone(),
        )
        .expect("open manager");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-1", "sandbox-1", 100).expect("request"),
            )
            .expect("acquire");
    }

    clock.set(1_100);
    let driver = FakeReconcileDriver::present("uid-1");
    let audit = MemoryLifecycleAuditSink::new();
    let restarted = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock.clone(),
    )
    .expect("restart manager");
    let report = block_on(restarted.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect("reconcile expired lease");
    assert_eq!(report.status(), ReconcileStatus::Reaped);
    assert_eq!(report.attempt(), 1);
    assert!(!driver.is_present());

    let events = audit.events().expect("audit events");
    assert_eq!(events.len(), 2);
    assert_event(
        &events[0],
        CleanupReason::LeaseExpired,
        CleanupOutcome::Started,
        1,
    );
    assert_event(
        &events[1],
        CleanupReason::LeaseExpired,
        CleanupOutcome::Reaped,
        1,
    );
    for event in &events {
        assert_eq!(event.sandbox_id(), "sandbox-1");
        assert_eq!(event.lease_id(), "lease-1");
    }

    // The restarted manager stops before the next one takes the state.
    drop(restarted);
    let after_restart = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock,
    )
    .expect("restart after cleanup");
    let idle = block_on(after_restart.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect("completed cleanup is idempotent");
    assert_eq!(idle.status(), ReconcileStatus::NoWork);
    assert_eq!(driver.reap_calls(), 1);
}

#[test]
fn failed_cleanup_remains_visible_and_resumes_after_restart() {
    let directory = TestDirectory::new();
    let state_path = directory.path().join("state.json");
    let clock = FakeClock::new(2_000);
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let manager = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock.clone(),
    )
    .expect("open manager");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 100).expect("request"),
        )
        .expect("acquire");
    drop(manager);
    clock.set(2_100);

    let driver = FakeReconcileDriver::failing("uid-1", 1);
    let audit = MemoryLifecycleAuditSink::new();
    let first = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock.clone(),
    )
    .expect("first restart");
    let error = block_on(first.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect_err("driver failure must be returned");
    assert_eq!(error.code(), ManagerErrorCode::Reconciliation);
    assert_eq!(
        audit
            .events()
            .expect("events")
            .last()
            .expect("failed event")
            .outcome(),
        CleanupOutcome::Failed
    );
    drop(first);

    let resumed = LeaseManager::open(
        FileStateStore::open(&state_path).expect("state lock"),
        clock,
    )
    .expect("second restart");
    let report = block_on(resumed.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect("retry succeeds");
    assert_eq!(report.status(), ReconcileStatus::Reaped);
    assert_eq!(report.attempt(), 2);
    assert_eq!(driver.reap_calls(), 2);
}

#[test]
fn released_already_absent_resource_completes_idempotently() {
    let manager = LeaseManager::open(
        tahiti_manager::MemoryStateStore::new(),
        FakeClock::new(1_000),
    )
    .expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire");
    manager
        .release(
            &owner,
            &tahiti_manager::LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
        )
        .expect("release");
    let driver = FakeReconcileDriver::present("uid-1");
    driver.present.store(false, Ordering::SeqCst);
    let audit = MemoryLifecycleAuditSink::new();

    let report = block_on(manager.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect("already absent is successful");
    assert_eq!(report.status(), ReconcileStatus::AlreadyAbsent);
    assert_event(
        audit
            .events()
            .expect("events")
            .last()
            .expect("completion event"),
        CleanupReason::LeaseReleased,
        CleanupOutcome::AlreadyAbsent,
        1,
    );
    assert_eq!(driver.reap_calls(), 0);
}

#[test]
fn cleanup_retries_are_bounded_and_exhaustion_is_visible() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(tahiti_manager::MemoryStateStore::new(), clock.clone())
        .expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 1).expect("request"),
        )
        .expect("acquire");
    clock.set(1_001);
    let driver = FakeReconcileDriver::failing("uid-1", usize::MAX);
    let audit = MemoryLifecycleAuditSink::new();

    for _attempt in 0..MAX_RECONCILE_ATTEMPTS {
        let error = block_on(manager.reconcile_once(&driver, &audit, &CancellationToken::new()))
            .expect_err("configured failure");
        assert_eq!(error.code(), ManagerErrorCode::Reconciliation);
    }
    let exhausted = block_on(manager.reconcile_once(&driver, &audit, &CancellationToken::new()))
        .expect_err("retry budget must remain exhausted");
    assert_eq!(exhausted.code(), ManagerErrorCode::RetriesExhausted);
    assert_eq!(driver.reap_calls(), usize::from(MAX_RECONCILE_ATTEMPTS));
}

#[test]
fn a_sandbox_awaiting_cleanup_cannot_be_reacquired_until_it_is_reaped() {
    for release in [false, true] {
        let clock = FakeClock::new(1_000);
        let manager = LeaseManager::open(tahiti_manager::MemoryStateStore::new(), clock.clone())
            .expect("open manager");
        let owner = authorization("tenant-a", "workspace-a", "run-a");
        let other = authorization("tenant-b", "workspace-b", "run-b");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-1", "sandbox-1", 100).expect("request"),
            )
            .expect("acquire");
        if release {
            manager
                .release(
                    &owner,
                    &tahiti_manager::LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
                )
                .expect("release");
        } else {
            clock.set(1_100);
        }

        // The old sandbox may still be running. Handing its ID to a new
        // lease in its workspace would drop its cleanup and leave it
        // running unleased.
        let same_workspace = authorization("tenant-a", "workspace-a", "run-2");
        for (caller, lease) in [(&same_workspace, "lease-2"), (&owner, "lease-3")] {
            let error = manager
                .acquire(
                    caller,
                    &LeaseRequest::new(lease, "sandbox-1", 100).expect("request"),
                )
                .expect_err("pending cleanup blocks reacquisition");
            assert_eq!(error.code(), ManagerErrorCode::Conflict);
        }
        // Another tenant's ID of the same name is its own sandbox.
        manager
            .acquire(
                &other,
                &LeaseRequest::new("lease-other", "sandbox-1", 1_000).expect("request"),
            )
            .expect("another tenant is never blocked");

        let driver = FakeReconcileDriver::present("uid-1");
        let audit = MemoryLifecycleAuditSink::new();
        let report = block_on(manager.reconcile_once(&driver, &audit, &CancellationToken::new()))
            .expect("reconcile");
        assert_eq!(report.status(), ReconcileStatus::Reaped);
        assert_eq!(driver.reap_calls(), 1);

        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-3", "sandbox-1", 100).expect("request"),
            )
            .expect("a reaped sandbox can be leased again");
    }
}

#[test]
fn audit_failure_prevents_cleanup_and_is_returned() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(tahiti_manager::MemoryStateStore::new(), clock.clone())
        .expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 1).expect("request"),
        )
        .expect("acquire");
    clock.set(1_001);
    let driver = FakeReconcileDriver::present("uid-1");

    let error =
        block_on(manager.reconcile_once(&driver, &FailingAuditSink, &CancellationToken::new()))
            .expect_err("audit failure must be returned");
    assert_eq!(error.code(), ManagerErrorCode::Audit);
    assert!(driver.is_present());
    assert_eq!(driver.reap_calls(), 0);
}

#[test]
fn file_audit_sink_preserves_correlated_external_evidence() {
    let directory = TestDirectory::new();
    let audit_path = directory.path().join("lifecycle-audit.jsonl");
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(tahiti_manager::MemoryStateStore::new(), clock.clone())
        .expect("open manager");
    manager
        .acquire(
            &authorization("tenant-a", "workspace-a", "run-a"),
            &LeaseRequest::new("lease-1", "sandbox-1", 1).expect("request"),
        )
        .expect("acquire");
    clock.set(1_001);
    let sink = FileLifecycleAuditSink::new(&audit_path);
    block_on(manager.reconcile_once(
        &FakeReconcileDriver::present("uid-1"),
        &sink,
        &CancellationToken::new(),
    ))
    .expect("reconcile");

    let evidence = std::fs::read_to_string(&audit_path).expect("audit evidence");
    assert_eq!(evidence.lines().count(), 2);
    assert!(evidence.contains("sandbox-1"));
    assert!(evidence.contains("lease-1"));
    assert!(evidence.contains("reaped"));
    assert_eq!(
        format!("{sink:?}"),
        "FileLifecycleAuditSink { path: redacted }"
    );
    assert_private_permissions(&audit_path);
}

#[test]
fn audit_sink_failures_are_sanitized_and_explicit() {
    let directory = TestDirectory::new();
    let sink = FileLifecycleAuditSink::new(directory.path());
    let event = LifecycleAuditEventFixture::expired();

    let error = sink
        .record(&event)
        .expect_err("a directory cannot store JSONL audit evidence");
    assert_eq!(error, AuditSinkError::unavailable());
    assert_eq!(error.to_string(), "lifecycle audit storage failed");
}

fn assert_event(
    event: &LifecycleAuditEvent,
    reason: CleanupReason,
    outcome: CleanupOutcome,
    attempt: u8,
) {
    assert_eq!(event.reason(), reason);
    assert_eq!(event.outcome(), outcome);
    assert_eq!(event.attempt(), attempt);
    assert!(event.recorded_at_unix_ms() > 0);
    assert_eq!(
        format!("{event:?}"),
        "LifecycleAuditEvent { redacted: true }"
    );
}

struct LifecycleAuditEventFixture;

impl LifecycleAuditEventFixture {
    fn expired() -> LifecycleAuditEvent {
        serde_json::from_str(
            r#"{"sandbox_id":"sandbox-1","lease_id":"lease-1","reason":"lease_expired","outcome":"failed","attempt":1,"recorded_at_unix_ms":1}"#,
        )
        .expect("valid lifecycle audit fixture")
    }
}

struct FailingAuditSink;

impl LifecycleAuditSink for FailingAuditSink {
    fn record(&self, _event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::unavailable())
    }
}

struct FakeReconcileDriver {
    present: Arc<AtomicBool>,
    uid: String,
    remaining_failures: AtomicUsize,
    reap_calls: AtomicUsize,
    last_target: Mutex<Option<ReconcileTarget>>,
}

impl FakeReconcileDriver {
    fn present(uid: &str) -> Self {
        Self::failing(uid, 0)
    }

    fn failing(uid: &str, failures: usize) -> Self {
        Self {
            present: Arc::new(AtomicBool::new(true)),
            uid: uid.to_owned(),
            remaining_failures: AtomicUsize::new(failures),
            reap_calls: AtomicUsize::new(0),
            last_target: Mutex::new(None),
        }
    }

    fn is_present(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }

    fn reap_calls(&self) -> usize {
        self.reap_calls.load(Ordering::SeqCst)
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
            self.reap_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .remaining_failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                    value.checked_sub(1)
                })
                .is_ok()
            {
                return Err(DriverError::internal());
            }
            self.present.store(false, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tahiti-reconcile-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("create test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).expect("remove test directory");
    }
}

#[cfg(unix)]
fn assert_private_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path)
        .expect("audit metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(not(unix))]
fn assert_private_permissions(_path: &Path) {}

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
