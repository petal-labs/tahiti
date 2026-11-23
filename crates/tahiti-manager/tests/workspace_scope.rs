//! Sandbox IDs are scoped to the owning tenant and workspace (#150): a claim
//! never reveals or depends on another workspace's sandboxes.

mod support;

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::{
    CancellationToken, ReconcileDriver, ReconcileFuture, ReconcileObservation, ReconcileTarget,
};
use tahiti_manager::{
    FakeClock, IdempotentAcquireRequest, LeaseManager, LeaseRequest, LeaseTarget, ManagerErrorCode,
    MemoryLifecycleAuditSink, MemoryPauseResumeAuditSink, MemoryStateStore, ReconcileStatus,
    StateStore,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use support::authorization_until;

const SANDBOX: &str = "sandbox-1";

fn tenant_a() -> AuthorizationContext {
    authorization_until("tenant-a", "workspace-a", "run-a", 100_000)
}

fn tenant_b() -> AuthorizationContext {
    authorization_until("tenant-b", "workspace-b", "run-b", 100_000)
}

fn tenant_a_other_workspace() -> AuthorizationContext {
    authorization_until("tenant-a", "workspace-z", "run-a", 100_000)
}

fn manager_at(now: u64) -> (LeaseManager<MemoryStateStore, FakeClock>, FakeClock) {
    let clock = FakeClock::new(now);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open");
    (manager, clock)
}

fn claim(key: &str, lease: &str, sandbox: &str, duration_ms: u64) -> IdempotentAcquireRequest {
    IdempotentAcquireRequest::new(
        key,
        lease,
        SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: sandbox.to_owned(),
            image: "image@sha256:111".to_owned(),
            scopes: Vec::new(),
        },
        duration_ms,
    )
    .expect("claim")
}

fn target(lease: &str, sandbox: &str) -> LeaseTarget {
    LeaseTarget::new(lease, sandbox).expect("target")
}

#[test]
fn two_tenants_and_two_workspaces_hold_the_same_sandbox_id_at_once() {
    let (manager, _clock) = manager_at(1_000);
    let holders = [
        (tenant_a(), "lease-a"),
        (tenant_b(), "lease-b"),
        (tenant_a_other_workspace(), "lease-z"),
    ];
    for (owner, lease) in &holders {
        let granted = manager
            .acquire_idempotent(owner, &claim("key-1", lease, SANDBOX, 500))
            .expect("each workspace claims the ID for itself");
        assert_eq!(granted.lease_id, *lease);
        assert_eq!(granted.sandbox_id, SANDBOX);
    }
    for (owner, lease) in &holders {
        let active = manager
            .active_lease(owner, &target(lease, SANDBOX))
            .expect("every holder keeps its own lease");
        assert_eq!(active.expires_at_unix_ms, 1_500);
    }
}

/// What tenant B sees when it claims `sandbox`, after tenant A has done
/// `setup` to the same manager.
fn b_claims_after(setup: impl Fn(&LeaseManager<MemoryStateStore, FakeClock>)) -> String {
    let (manager, _clock) = manager_at(1_000);
    setup(&manager);
    let answer = manager.acquire_idempotent(&tenant_b(), &claim("key-b", "lease-b", SANDBOX, 500));
    format!("{answer:?}")
}

#[test]
fn a_claim_answers_the_same_whatever_another_tenant_holds() {
    let nobody = b_claims_after(|_manager| {});
    let held = b_claims_after(|manager| {
        manager
            .acquire_idempotent(&tenant_a(), &claim("key-a", "lease-a", SANDBOX, 500))
            .expect("A holds the ID");
    });
    let awaiting_reap = b_claims_after(|manager| {
        manager
            .acquire(
                &tenant_a(),
                &LeaseRequest::new("lease-a", SANDBOX, 500).expect("request"),
            )
            .expect("A holds the ID");
        manager
            .release(&tenant_a(), &target("lease-a", SANDBOX))
            .expect("A releases, and the sandbox waits to be reaped");
    });
    let paused = b_claims_after(|manager| {
        manager
            .acquire(
                &tenant_a(),
                &LeaseRequest::new("lease-a", SANDBOX, 500).expect("request"),
            )
            .expect("A holds the ID");
        manager
            .pause(
                &tenant_a(),
                &target("lease-a", SANDBOX),
                &MemoryPauseResumeAuditSink::new(),
                &CancellationToken::new(),
            )
            .expect("A pauses");
    });
    assert!(nobody.starts_with("Ok("), "{nobody}");
    assert_eq!(held, nobody, "an ID A holds looks unheld to B");
    assert_eq!(
        awaiting_reap, nobody,
        "an ID awaiting A's reap looks unheld"
    );
    assert_eq!(paused, nobody, "an ID A paused looks unheld");
}

#[test]
fn a_lease_conflict_arises_only_from_the_callers_own_workspace() {
    let (manager, _clock) = manager_at(1_000);
    let same_workspace_other_run = authorization_until("tenant-a", "workspace-a", "run-2", 100_000);
    manager
        .acquire_idempotent(&tenant_a(), &claim("key-1", "lease-1", SANDBOX, 500))
        .expect("first claim");
    let error = manager
        .acquire_idempotent(
            &same_workspace_other_run,
            &claim("key-2", "lease-2", SANDBOX, 500),
        )
        .expect_err("a sandbox has one writer within its workspace");
    assert_eq!(error.code(), ManagerErrorCode::Conflict);
}

#[test]
fn lease_ids_stay_globally_unique_and_foreign_leases_are_refused() {
    let (manager, _clock) = manager_at(1_000);
    manager
        .acquire_idempotent(&tenant_a(), &claim("key-a", "lease-a", SANDBOX, 500))
        .expect("A claims");
    manager
        .acquire_idempotent(&tenant_b(), &claim("key-b", "lease-b", SANDBOX, 500))
        .expect("B claims the same ID");

    assert_eq!(
        manager
            .acquire(
                &tenant_b(),
                &LeaseRequest::new("lease-a", "sandbox-2", 500).expect("request")
            )
            .expect_err("a lease ID is never reused")
            .code(),
        ManagerErrorCode::Conflict
    );
    assert_eq!(
        manager
            .lease_by_id(&tenant_b(), "lease-a")
            .expect_err("A's lease is not B's")
            .code(),
        ManagerErrorCode::NotFound
    );
    // B names A's lease on the ID both hold: it reaches only B's own record,
    // whose lease is another one.
    for error in [
        manager
            .renew(&tenant_b(), &target("lease-a", SANDBOX), 500)
            .expect_err("renew"),
        manager
            .active_lease(&tenant_b(), &target("lease-a", SANDBOX))
            .expect_err("verify"),
        manager
            .release(&tenant_b(), &target("lease-a", SANDBOX))
            .expect_err("release"),
    ] {
        assert_eq!(error.code(), ManagerErrorCode::StaleLease);
    }
    manager
        .active_lease(&tenant_a(), &target("lease-a", SANDBOX))
        .expect("A's lease is untouched");
}

#[test]
fn claim_release_expiry_and_reap_in_one_workspace_leave_the_other_untouched() {
    for (first, second) in [(tenant_a(), tenant_b()), (tenant_b(), tenant_a())] {
        let (manager, clock) = manager_at(1_000);
        manager
            .acquire_idempotent(&first, &claim("key-1", "lease-1", SANDBOX, 500))
            .expect("first claims");
        manager
            .transition(&first, &target("lease-1", SANDBOX), SandboxState::Ready)
            .expect("first is ready");
        manager
            .acquire_idempotent(&second, &claim("key-2", "lease-2", SANDBOX, 100))
            .expect("second claims the same ID");
        assert_untouched(&manager, &first, "lease-1", 1_500, SandboxState::Ready);

        let released = manager
            .release_claim(&second, "key-2", SANDBOX)
            .expect("second releases");
        assert_eq!(released.state, SandboxState::Stopped);
        assert_untouched(&manager, &first, "lease-1", 1_500, SandboxState::Ready);

        let driver = RecordingDriver::default();
        let report = block_on(manager.reconcile_once(
            &driver,
            &MemoryLifecycleAuditSink::new(),
            &CancellationToken::new(),
        ))
        .expect("reap the released sandbox");
        assert_eq!(report.status(), ReconcileStatus::AlreadyAbsent);
        assert_eq!(
            driver.owners(),
            vec![owner_of(&second)],
            "only second's is reaped"
        );
        assert_untouched(&manager, &first, "lease-1", 1_500, SandboxState::Ready);

        manager
            .acquire_idempotent(&second, &claim("key-3", "lease-3", SANDBOX, 100))
            .expect("second reclaims its reaped ID");
        clock.set(1_200);
        assert_eq!(
            manager.expire().expect("expire"),
            1,
            "only second's expires"
        );
        assert_untouched(&manager, &first, "lease-1", 1_500, SandboxState::Ready);
        assert_eq!(
            manager
                .active_lease(&second, &target("lease-3", SANDBOX))
                .expect_err("second's lease expired")
                .code(),
            ManagerErrorCode::StaleLease
        );
        let report = block_on(manager.reconcile_once(
            &driver,
            &MemoryLifecycleAuditSink::new(),
            &CancellationToken::new(),
        ))
        .expect("reap the expired sandbox");
        assert_eq!(report.status(), ReconcileStatus::AlreadyAbsent);
        assert_eq!(driver.owners(), vec![owner_of(&second), owner_of(&second)]);
        assert_untouched(&manager, &first, "lease-1", 1_500, SandboxState::Ready);
    }
}

#[test]
fn pause_reap_and_resume_work_per_workspace() {
    let (manager, _clock) = manager_at(1_000);
    let (audit, cancellation) = (MemoryPauseResumeAuditSink::new(), CancellationToken::new());
    manager
        .acquire(
            &tenant_a(),
            &LeaseRequest::new("lease-a", SANDBOX, 500).expect("request"),
        )
        .expect("A claims");
    manager
        .pause(
            &tenant_a(),
            &target("lease-a", SANDBOX),
            &audit,
            &cancellation,
        )
        .expect("A pauses");
    manager
        .acquire(
            &tenant_b(),
            &LeaseRequest::new("lease-b", SANDBOX, 500).expect("request"),
        )
        .expect("B claims the ID A paused");
    assert_eq!(
        manager
            .resume(
                &tenant_b(),
                &LeaseRequest::new("lease-b2", SANDBOX, 500).expect("request"),
                &audit,
                &cancellation,
            )
            .expect_err("B has nothing paused")
            .code(),
        ManagerErrorCode::Conflict,
        "B's own running sandbox conflicts; A's paused one is invisible"
    );

    let driver = RecordingDriver::default();
    block_on(manager.reconcile_once(&driver, &MemoryLifecycleAuditSink::new(), &cancellation))
        .expect("reclaim A's paused compute");
    assert_eq!(driver.owners(), vec![owner_of(&tenant_a())]);

    let resumed = manager
        .resume(
            &tenant_a(),
            &LeaseRequest::new("lease-a2", SANDBOX, 500).expect("request"),
            &audit,
            &cancellation,
        )
        .expect("A resumes its own sandbox");
    assert_eq!(resumed.lease_id, "lease-a2");
    assert_untouched(
        &manager,
        &tenant_b(),
        "lease-b",
        1_500,
        SandboxState::Pending,
    );
}

/// The exact state file a version-1 manager wrote for one active lease.
const VERSION_1_STATE: &str = r#"{"version":1,"records":{"sandbox-1":{"owner":{"tenant":"tenant-a","workspace":"workspace-a","run":"run-a"},"lease_id":"lease-1","sandbox_id":"sandbox-1","expires_at_unix_ms":1500,"lease_state":"active","pause_state":"running","sandbox_state":"pending","audit":{"event":"acquired","recorded_at_unix_ms":1000},"cleanup":{"attempts":0,"complete":false,"last_failed":false}}},"idempotency":{}}"#;

#[test]
fn a_version_1_state_file_is_migrated_to_workspace_scoped_keys() {
    let store = MemoryStateStore::new();
    store.save(VERSION_1_STATE.as_bytes()).expect("seed");
    let clock = FakeClock::new(1_200);
    let manager = LeaseManager::open(store.clone(), clock).expect("migrate on open");

    let persisted: serde_json::Value =
        serde_json::from_slice(&store.load().expect("load").expect("state")).expect("json");
    assert_eq!(
        persisted["version"], 2,
        "the migration is committed at once"
    );
    let keys: Vec<&String> = persisted["records"]
        .as_object()
        .expect("records")
        .keys()
        .collect();
    assert_eq!(keys, ["tenant-a:workspace-a:sandbox-1"]);

    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 100_000);
    let lease = manager
        .active_lease(&owner, &target("lease-1", SANDBOX))
        .expect("the migrated lease still belongs to its owner");
    assert_eq!(lease.expires_at_unix_ms, 1_500);
    manager
        .acquire(
            &tenant_b(),
            &LeaseRequest::new("lease-b", SANDBOX, 500).expect("request"),
        )
        .expect("and no longer blocks another tenant");
}

#[test]
fn a_state_file_that_could_be_misread_is_refused() {
    let unscoped_v2 = VERSION_1_STATE.replacen(r#""version":1"#, r#""version":2"#, 1);
    let mismatched_v1 = VERSION_1_STATE.replacen(r#"{"sandbox-1":"#, r#"{"sandbox-9":"#, 1);
    let scoped_v1 = VERSION_1_STATE.replacen(
        r#"{"sandbox-1":"#,
        r#"{"tenant-a:workspace-a:sandbox-1":"#,
        1,
    );
    let foreign_scope_v2 = unscoped_v2.replacen(
        r#"{"sandbox-1":"#,
        r#"{"tenant-b:workspace-b:sandbox-1":"#,
        1,
    );
    let unknown_version = VERSION_1_STATE.replacen(r#""version":1"#, r#""version":3"#, 1);
    for state in [
        unscoped_v2,
        mismatched_v1,
        scoped_v1,
        foreign_scope_v2,
        unknown_version,
    ] {
        let store = MemoryStateStore::new();
        store.save(state.as_bytes()).expect("seed");
        let error = LeaseManager::open(store.clone(), FakeClock::new(1_000))
            .err()
            .expect("refused");
        assert_eq!(error.code(), ManagerErrorCode::Persistence, "{state}");
        assert_eq!(
            store.load().expect("load").expect("state"),
            state.as_bytes(),
            "a refused file is never rewritten"
        );
    }
}

fn owner_of(authorization: &AuthorizationContext) -> (String, String) {
    (
        authorization.tenant().to_owned(),
        authorization.workspace().to_owned(),
    )
}

fn assert_untouched(
    manager: &LeaseManager<MemoryStateStore, FakeClock>,
    owner: &AuthorizationContext,
    lease: &str,
    expires_at_unix_ms: u64,
    state: SandboxState,
) {
    let active = manager
        .active_lease(owner, &target(lease, SANDBOX))
        .expect("the other workspace's lease is active");
    assert_eq!(active.expires_at_unix_ms, expires_at_unix_ms);
    let status = manager
        .status(owner, &target(lease, SANDBOX))
        .expect("status");
    assert_eq!(status.state, state);
}

/// Records whose sandbox each reconcile pass reached; every one is absent.
#[derive(Default)]
struct RecordingDriver {
    owners: Arc<Mutex<Vec<(String, String)>>>,
}

impl RecordingDriver {
    fn owners(&self) -> Vec<(String, String)> {
        self.owners.lock().expect("owners").clone()
    }
}

impl ReconcileDriver for RecordingDriver {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        self.owners
            .lock()
            .expect("owners")
            .push((target.tenant().to_owned(), target.workspace().to_owned()));
        Box::pin(async { Ok(None) })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        std::thread::yield_now();
    }
}
