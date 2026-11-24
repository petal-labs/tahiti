//! The operator command that finishes a cleanup the reconciler gave up on
//! (#145): bound to one tenant, workspace, sandbox, lease, and resource UID,
//! audited before it acts, idempotent, and refused for anything still live.

mod support;

use std::{
    future::Future,
    pin::pin,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use tahiti_driver::{
    CancellationToken, DriverError, ReconcileDriver, ReconcileFuture, ReconcileObservation,
    ReconcileTarget,
};
use tahiti_manager::{
    AuditSinkError, CleanupOutcome, CleanupReason, ExhaustedCleanup, ExhaustedCleanupStatus,
    FakeClock, LeaseManager, LeaseRequest, LifecycleAuditEvent, LifecycleAuditSink,
    MAX_RECONCILE_ATTEMPTS, ManagerErrorCode, MemoryLifecycleAuditSink, MemoryStateStore,
};

use support::authorization;

type Manager = LeaseManager<MemoryStateStore, FakeClock>;

/// A manager holding tenant A's `sandbox-1` under `lease-1`, ended, whose
/// cleanup failed every allowed attempt against a cluster that still runs
/// it as `uid-1`.
fn exhausted() -> (Manager, Cluster) {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    acquire(&manager, "tenant-a", "workspace-a", "lease-1", "sandbox-1");
    clock.set(1_001);
    let cluster = Cluster::running("uid-1");
    cluster.fail_reaps(true);
    let audit = MemoryLifecycleAuditSink::new();
    for _attempt in 0..MAX_RECONCILE_ATTEMPTS {
        let error = block_on(manager.reconcile_once(&cluster, &audit, &CancellationToken::new()))
            .expect_err("configured reap failure");
        assert_eq!(error.code(), ManagerErrorCode::Reconciliation);
    }
    let error = block_on(manager.reconcile_once(&cluster, &audit, &CancellationToken::new()))
        .expect_err("exhausted");
    assert_eq!(error.code(), ManagerErrorCode::RetriesExhausted);
    cluster.fail_reaps(false);
    cluster.reset_calls();
    (manager, cluster)
}

fn acquire(manager: &Manager, tenant: &str, workspace: &str, lease: &str, sandbox: &str) {
    manager
        .acquire(
            &authorization(tenant, workspace, "run-a"),
            &LeaseRequest::new(lease, sandbox, 1).expect("request"),
        )
        .expect("acquire");
}

fn request(tenant: &str, lease: &str, uid: Option<&str>) -> ExhaustedCleanup {
    ExhaustedCleanup::new(tenant, "workspace-a", "sandbox-1", lease, uid).expect("request")
}

fn clear(
    manager: &Manager,
    cluster: &Cluster,
    audit: &dyn LifecycleAuditSink,
    request: &ExhaustedCleanup,
) -> Result<ExhaustedCleanupStatus, ManagerErrorCode> {
    block_on(manager.clear_exhausted(request, cluster, &Audit(audit), &CancellationToken::new()))
        .map_err(|error| error.code())
}

/// Whether tenant A can lease `sandbox-1` again: only once it is cleared.
fn reusable(manager: &Manager) -> bool {
    manager
        .acquire(
            &authorization("tenant-a", "workspace-a", "run-a"),
            &LeaseRequest::new("lease-2", "sandbox-1", 1_000).expect("request"),
        )
        .is_ok()
}

#[test]
fn a_gone_sandbox_is_cleared_and_its_id_released() {
    let (manager, cluster) = exhausted();
    cluster.remove();
    let audit = MemoryLifecycleAuditSink::new();

    let status = clear(
        &manager,
        &cluster,
        &audit,
        &request("tenant-a", "lease-1", None),
    );

    assert_eq!(status, Ok(ExhaustedCleanupStatus::AlreadyAbsent));
    assert_eq!(cluster.reaps(), 0);
    let events = audit.events().expect("events");
    let outcomes: Vec<_> = events.iter().map(LifecycleAuditEvent::outcome).collect();
    assert_eq!(
        outcomes,
        [CleanupOutcome::Started, CleanupOutcome::AlreadyAbsent]
    );
    for event in &events {
        assert_eq!(event.reason(), CleanupReason::OperatorRequested);
        assert_eq!(event.sandbox_id(), "sandbox-1");
        assert_eq!(event.lease_id(), "lease-1");
    }
    assert!(reusable(&manager));
}

#[test]
fn a_running_sandbox_is_reaped_only_by_its_confirmed_uid() {
    let (manager, cluster) = exhausted();
    let audit = MemoryLifecycleAuditSink::new();

    for uid in [None, Some("uid-other")] {
        assert_eq!(
            clear(
                &manager,
                &cluster,
                &audit,
                &request("tenant-a", "lease-1", uid)
            ),
            Err(ManagerErrorCode::ResourceUnconfirmed)
        );
    }
    assert_eq!(cluster.reaps(), 0);
    assert!(cluster.is_running());
    assert!(!reusable(&manager));
    let refused = audit.events().expect("events");
    assert_eq!(
        refused.last().map(LifecycleAuditEvent::outcome),
        Some(CleanupOutcome::Refused)
    );

    let status = clear(
        &manager,
        &cluster,
        &audit,
        &request("tenant-a", "lease-1", Some("uid-1")),
    );
    assert_eq!(status, Ok(ExhaustedCleanupStatus::Reaped));
    assert_eq!(cluster.reaps(), 1);
    assert_eq!(cluster.reaped_uid().as_deref(), Some("uid-1"));
    assert!(!cluster.is_running());
    assert_eq!(
        audit
            .events()
            .expect("events")
            .last()
            .map(LifecycleAuditEvent::outcome),
        Some(CleanupOutcome::Reaped)
    );
    assert!(reusable(&manager));
}

#[test]
fn clearing_is_idempotent() {
    let (manager, cluster) = exhausted();
    cluster.remove();
    let audit = MemoryLifecycleAuditSink::new();
    let once = request("tenant-a", "lease-1", None);
    assert_eq!(
        clear(&manager, &cluster, &audit, &once),
        Ok(ExhaustedCleanupStatus::AlreadyAbsent)
    );
    let recorded = audit.events().expect("events").len();
    let observed = cluster.observes();

    assert_eq!(
        clear(&manager, &cluster, &audit, &once),
        Ok(ExhaustedCleanupStatus::AlreadyClear)
    );
    // Nothing left to do: no audit, no cluster call.
    assert_eq!(audit.events().expect("events").len(), recorded);
    assert_eq!(cluster.observes(), observed);
}

#[test]
fn no_request_reaches_another_tenants_record_or_a_later_lease() {
    let (manager, cluster) = exhausted();
    // Tenant B holds its own sandbox-1, exhausted the same way.
    acquire(&manager, "tenant-b", "workspace-a", "lease-b", "sandbox-1");
    let audit = MemoryLifecycleAuditSink::new();

    // The right tenant, the wrong lease; and the right lease named under the
    // wrong tenant. Both look already clear and touch nothing.
    for named in [
        request("tenant-a", "lease-b", Some("uid-1")),
        request("tenant-b", "lease-1", Some("uid-1")),
    ] {
        assert_eq!(
            clear(&manager, &cluster, &audit, &named),
            Ok(ExhaustedCleanupStatus::AlreadyClear)
        );
    }
    assert_eq!(cluster.observes(), 0);
    assert_eq!(audit.events().expect("events").len(), 0);
    assert!(!reusable(&manager));
}

#[test]
fn a_live_or_still_retrying_sandbox_is_refused() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    acquire(&manager, "tenant-a", "workspace-a", "lease-1", "sandbox-1");
    let cluster = Cluster::running("uid-1");
    let audit = MemoryLifecycleAuditSink::new();
    let named = request("tenant-a", "lease-1", Some("uid-1"));

    // An active lease.
    assert_eq!(
        clear(&manager, &cluster, &audit, &named),
        Err(ManagerErrorCode::NotExhausted)
    );
    // Ended, with one failed cleanup and retries left.
    clock.set(1_001);
    cluster.fail_reaps(true);
    let _failed = block_on(manager.reconcile_once(
        &cluster,
        &MemoryLifecycleAuditSink::new(),
        &CancellationToken::new(),
    ));
    assert_eq!(
        clear(&manager, &cluster, &audit, &named),
        Err(ManagerErrorCode::NotExhausted)
    );
    assert!(cluster.is_running());
    assert_eq!(audit.events().expect("events").len(), 0);
}

#[test]
fn nothing_acts_without_audit() {
    let (manager, cluster) = exhausted();
    let status = clear(
        &manager,
        &cluster,
        &FailingAudit,
        &request("tenant-a", "lease-1", Some("uid-1")),
    );
    assert_eq!(status, Err(ManagerErrorCode::Audit));
    assert_eq!(cluster.observes(), 0);
    assert!(cluster.is_running());
    assert!(!reusable(&manager));
}

#[test]
fn a_cluster_failure_leaves_the_record_reserved() {
    let (manager, cluster) = exhausted();
    let audit = MemoryLifecycleAuditSink::new();
    cluster.fail_observes(true);
    let status = clear(
        &manager,
        &cluster,
        &audit,
        &request("tenant-a", "lease-1", Some("uid-1")),
    );
    assert_eq!(status, Err(ManagerErrorCode::Reconciliation));
    assert_eq!(
        audit
            .events()
            .expect("events")
            .last()
            .map(LifecycleAuditEvent::outcome),
        Some(CleanupOutcome::Failed)
    );
    assert!(!reusable(&manager));

    // Once the cluster is back, the same command finishes.
    cluster.fail_observes(false);
    assert_eq!(
        clear(
            &manager,
            &cluster,
            &audit,
            &request("tenant-a", "lease-1", Some("uid-1")),
        ),
        Ok(ExhaustedCleanupStatus::Reaped)
    );
}

#[test]
fn requests_are_validated_and_redacted() {
    for (tenant, sandbox, lease, uid) in [
        ("", "sandbox-1", "lease-1", None),
        ("tenant:a", "sandbox-1", "lease-1", None),
        ("tenant-a", "sandbox/1", "lease-1", None),
        ("tenant-a", "sandbox-1", "", None),
        ("tenant-a", "sandbox-1", "lease-1", Some("")),
        ("tenant-a", "sandbox-1", "lease-1", Some("uid with space")),
    ] {
        let error = ExhaustedCleanup::new(tenant, "workspace-a", sandbox, lease, uid)
            .expect_err("malformed request");
        assert_eq!(error.code(), ManagerErrorCode::InvalidRequest);
    }
    let long = "u".repeat(129);
    assert!(
        ExhaustedCleanup::new(
            "tenant-a",
            "workspace-a",
            "sandbox-1",
            "lease-1",
            Some(&long)
        )
        .is_err()
    );
    assert_eq!(
        format!("{:?}", request("tenant-a", "lease-1", Some("uid-1"))),
        "ExhaustedCleanup { redacted: true }"
    );
}

/// Lends a sink as a sized one.
struct Audit<'a>(&'a dyn LifecycleAuditSink);

impl LifecycleAuditSink for Audit<'_> {
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        self.0.record(event)
    }
}

struct FailingAudit;

impl LifecycleAuditSink for FailingAudit {
    fn record(&self, _event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::unavailable())
    }
}

/// One sandbox resource, scriptable to fail.
struct Cluster {
    uid: String,
    running: AtomicBool,
    failing_reaps: AtomicBool,
    failing_observes: AtomicBool,
    observes: AtomicUsize,
    reaps: AtomicUsize,
    reaped_uid: Mutex<Option<String>>,
}

impl Cluster {
    fn running(uid: &str) -> Self {
        Self {
            uid: uid.to_owned(),
            running: AtomicBool::new(true),
            failing_reaps: AtomicBool::new(false),
            failing_observes: AtomicBool::new(false),
            observes: AtomicUsize::new(0),
            reaps: AtomicUsize::new(0),
            reaped_uid: Mutex::new(None),
        }
    }

    fn remove(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn fail_reaps(&self, failing: bool) {
        self.failing_reaps.store(failing, Ordering::SeqCst);
    }

    fn fail_observes(&self, failing: bool) {
        self.failing_observes.store(failing, Ordering::SeqCst);
    }

    fn reset_calls(&self) {
        self.observes.store(0, Ordering::SeqCst);
        self.reaps.store(0, Ordering::SeqCst);
    }

    fn observes(&self) -> usize {
        self.observes.load(Ordering::SeqCst)
    }

    fn reaps(&self) -> usize {
        self.reaps.load(Ordering::SeqCst)
    }

    fn reaped_uid(&self) -> Option<String> {
        self.reaped_uid.lock().expect("reaped uid").clone()
    }
}

impl ReconcileDriver for Cluster {
    fn observe<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move {
            self.observes.fetch_add(1, Ordering::SeqCst);
            if self.failing_observes.load(Ordering::SeqCst) {
                return Err(DriverError::internal());
            }
            if self.is_running() {
                Ok(Some(ReconcileObservation::new(&self.uid)?))
            } else {
                Ok(None)
            }
        })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            self.reaps.fetch_add(1, Ordering::SeqCst);
            if self.failing_reaps.load(Ordering::SeqCst) {
                return Err(DriverError::internal());
            }
            *self
                .reaped_uid
                .lock()
                .map_err(|_error| DriverError::internal())? =
                Some(observation.resource_uid().to_owned());
            self.running.store(false, Ordering::SeqCst);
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
