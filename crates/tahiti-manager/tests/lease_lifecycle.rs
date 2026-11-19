mod support;

use tahiti_manager::{
    AuditEvent, Clock, FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MAX_LEASE_DURATION_MS,
    ManagerErrorCode, MemoryStateStore, SystemClock,
};
use tahiti_protocol::SandboxState;

use support::authorization;

#[test]
fn acquire_renew_release_and_expiry_are_deterministic() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");

    let acquired = manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire lease");
    assert_eq!(acquired.expires_at_unix_ms, 1_500);

    clock.set(1_200);
    let renewed = manager
        .renew(&owner, &target("lease-1", "sandbox-1"), 1_000)
        .expect("renew lease");
    assert_eq!(renewed.expires_at_unix_ms, 2_200);

    let ready = manager
        .transition(&owner, &target("lease-1", "sandbox-1"), SandboxState::Ready)
        .expect("transition sandbox");
    assert_eq!(ready.state, SandboxState::Ready);

    manager
        .release(&owner, &target("lease-1", "sandbox-1"))
        .expect("release lease");
    let released = manager
        .renew(&owner, &target("lease-1", "sandbox-1"), 100)
        .expect_err("released lease must be stale");
    assert_eq!(released.code(), ManagerErrorCode::StaleLease);

    clock.set(3_000);
    let early = manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-2", "sandbox-1", 100).expect("request"),
        )
        .expect_err("a released sandbox awaits cleanup");
    assert_eq!(early.code(), ManagerErrorCode::Conflict);
    support::reconcile_absent(&manager);
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-2", "sandbox-1", 100).expect("request"),
        )
        .expect("reacquire reaped sandbox");
    clock.set(3_100);
    assert_eq!(manager.expire().expect("expire leases"), 1);
    let expired = manager
        .release(&owner, &target("lease-2", "sandbox-1"))
        .expect_err("expired lease must be stale");
    assert_eq!(expired.code(), ManagerErrorCode::StaleLease);
}

#[test]
fn only_active_owner_can_mutate_a_lease() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let second_owner = authorization("tenant-a", "workspace-a", "run-b");
    let other_workspace = authorization("tenant-a", "workspace-b", "run-a");

    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire lease");
    let conflict = manager
        .acquire(
            &second_owner,
            &LeaseRequest::new("lease-2", "sandbox-1", 500).expect("request"),
        )
        .expect_err("second owner must be rejected");
    assert_eq!(conflict.code(), ManagerErrorCode::Conflict);

    for error in [
        manager
            .renew(&other_workspace, &target("lease-1", "sandbox-1"), 500)
            .expect_err("cross-workspace renewal must fail"),
        manager
            .release(&other_workspace, &target("lease-1", "sandbox-1"))
            .expect_err("cross-workspace release must fail"),
        manager
            .transition(
                &other_workspace,
                &target("lease-1", "sandbox-1"),
                SandboxState::Ready,
            )
            .expect_err("cross-workspace transition must fail"),
    ] {
        assert_eq!(error.code(), ManagerErrorCode::NotFound);
    }
}

#[test]
fn stale_lease_and_invalid_transition_are_rejected_without_mutation() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");

    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-old", "sandbox-1", 100).expect("request"),
        )
        .expect("acquire old lease");
    clock.set(1_100);
    support::reconcile_absent(&manager);
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-new", "sandbox-1", 500).expect("request"),
        )
        .expect("replace reaped expired lease");

    let stale = manager
        .renew(&owner, &target("lease-old", "sandbox-1"), 500)
        .expect_err("old lease must not mutate replacement");
    assert_eq!(stale.code(), ManagerErrorCode::StaleLease);

    manager
        .transition(
            &owner,
            &target("lease-new", "sandbox-1"),
            SandboxState::Ready,
        )
        .expect("pending to ready");
    let invalid = manager
        .transition(
            &owner,
            &target("lease-new", "sandbox-1"),
            SandboxState::Pending,
        )
        .expect_err("ready to pending must fail");
    assert_eq!(invalid.code(), ManagerErrorCode::InvalidTransition);
    assert_eq!(
        manager
            .status(&owner, &target("lease-new", "sandbox-1"))
            .expect("status")
            .state,
        SandboxState::Ready
    );
}

#[test]
fn requests_errors_and_audit_fields_are_bounded_and_redacted() {
    let bad_value = "private/lease/value";
    let error =
        LeaseRequest::new(bad_value, "sandbox-1", 500).expect_err("malformed identifier must fail");
    assert_eq!(error.code(), ManagerErrorCode::InvalidRequest);
    assert!(!format!("{error:?}").contains(bad_value));
    assert!(!error.to_string().contains(bad_value));

    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-secret", "workspace-secret", "run-secret");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-secret", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire lease");
    let audit = manager
        .audit(&owner, &target("lease-secret", "sandbox-1"))
        .expect("audit fields");
    let rendered = format!("{audit:?}");
    assert_eq!(rendered, "LeaseAudit { redacted: true }");
    assert_eq!(audit.event(), AuditEvent::Acquired);
    assert_eq!(audit.recorded_at_unix_ms(), 1_000);
    assert!(audit.is_bound());
    for sensitive in [
        "tenant-secret",
        "workspace-secret",
        "run-secret",
        "lease-secret",
    ] {
        assert!(!rendered.contains(sensitive));
    }
}

#[test]
fn boundary_values_and_debug_output_are_safe() {
    assert!(LeaseRequest::new("lease-1", "sandbox-1", 0).is_err());
    assert!(LeaseRequest::new("lease-1", "sandbox-1", MAX_LEASE_DURATION_MS + 1).is_err());

    let request = LeaseRequest::new("lease-private", "sandbox-1", 1).expect("request");
    let target = LeaseTarget::new("lease-private", "sandbox-1").expect("target");
    assert_eq!(format!("{request:?}"), "LeaseRequest { redacted: true }");
    assert_eq!(format!("{target:?}"), "LeaseTarget { redacted: true }");

    let manager = LeaseManager::open(MemoryStateStore::new(), FakeClock::new(u64::MAX))
        .expect("open manager");
    let error = manager
        .acquire(&authorization("tenant-a", "workspace-a", "run-a"), &request)
        .expect_err("overflowing expiry must fail");
    assert_eq!(error.code(), ManagerErrorCode::InvalidRequest);
    assert_eq!(error.envelope().message, "manager request is invalid");

    assert!(SystemClock.now_unix_ms().expect("system clock") > 0);
}

#[test]
fn memory_store_state_can_be_reopened() {
    let store = MemoryStateStore::new();
    let clock = FakeClock::new(1_000);
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let target = target("lease-1", "sandbox-1");
    let manager = LeaseManager::open(store.clone(), clock.clone()).expect("open manager");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire");
    drop(manager);

    let restarted = LeaseManager::open(store, clock).expect("reopen manager");
    assert_eq!(
        restarted.status(&owner, &target).expect("status").state,
        SandboxState::Pending
    );
}

fn target(lease_id: &str, sandbox_id: &str) -> LeaseTarget {
    LeaseTarget::new(lease_id, sandbox_id).expect("target fixture")
}

#[test]
fn active_lease_reports_owner_bound_expiry_only() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let other = authorization("tenant-b", "workspace-b", "run-b");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("request"),
        )
        .expect("acquire lease");

    let lease = manager
        .active_lease(&owner, &target("lease-1", "sandbox-1"))
        .expect("active lease");
    assert_eq!(lease.lease_id, "lease-1");
    assert_eq!(lease.expires_at_unix_ms, 1_500);

    let foreign = manager
        .active_lease(&other, &target("lease-1", "sandbox-1"))
        .expect_err("other owner must not observe the lease");
    assert_eq!(foreign.code(), ManagerErrorCode::NotFound);

    clock.set(1_500);
    let stale = manager
        .active_lease(&owner, &target("lease-1", "sandbox-1"))
        .expect_err("expired lease must be stale");
    assert_eq!(stale.code(), ManagerErrorCode::StaleLease);
}
