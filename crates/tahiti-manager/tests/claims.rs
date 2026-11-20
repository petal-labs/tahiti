//! The claim operations protocol 1.7 serves: a replay that ignores the
//! server-chosen lease ID, release by Idempotency-Key, lookup by lease ID, and
//! renewal that keeps a claim releasable.

mod support;

use tahiti_manager::{
    FakeClock, IDEMPOTENCY_RETENTION_MS, IdempotentAcquireRequest, LeaseManager, LeaseTarget,
    MAX_LEASE_DURATION_MS, ManagerErrorCode, MemoryStateStore,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use support::{authorization, authorization_until};

#[test]
fn a_replay_with_a_fresh_server_lease_id_returns_the_recorded_lease() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");

    let first = manager
        .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
        .expect("first acquisition");
    let replay = manager
        .acquire_idempotent(&owner, &request("key-1", "lease-2", "sandbox-1", 500))
        .expect("the server picks a new lease ID for every call; the key decides");

    assert_eq!(replay, first);
    assert_eq!(replay.lease_id, "lease-1");
}

#[test]
fn releasing_a_claim_by_its_key_ends_that_claims_lease() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
        .expect("acquire");

    let status = manager
        .release_claim(&owner, "key-1", "sandbox-1")
        .expect("release by key");

    assert_eq!(status.state, SandboxState::Stopped);
    assert_eq!(status.sandbox_id, "sandbox-1");
    let error = manager
        .active_lease(&owner, &target("lease-1", "sandbox-1"))
        .expect_err("a released claim cannot act");
    assert_eq!(error.code(), ManagerErrorCode::StaleLease);
}

#[test]
fn releasing_an_unknown_foreign_or_mismatched_claim_reports_stopped_and_changes_nothing() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let other_tenant = authorization("tenant-b", "workspace-a", "run-a");
    let other_run = authorization("tenant-a", "workspace-a", "run-b");
    manager
        .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
        .expect("acquire");

    for (caller, key, sandbox) in [
        (&owner, "key-unknown", "sandbox-1"),
        (&owner, "key-1", "sandbox-other"),
        (&other_tenant, "key-1", "sandbox-1"),
        (&other_run, "key-1", "sandbox-1"),
    ] {
        let status = manager
            .release_claim(caller, key, sandbox)
            .expect("release is idempotent");
        assert_eq!(status.state, SandboxState::Stopped);
        assert_eq!(status.sandbox_id, sandbox);
    }

    manager
        .active_lease(&owner, &target("lease-1", "sandbox-1"))
        .expect("no other caller, key, or sandbox released the claim");
    for _attempt in 0..2 {
        let status = manager
            .release_claim(&owner, "key-1", "sandbox-1")
            .expect("a repeated release succeeds");
        assert_eq!(status.state, SandboxState::Stopped);
    }
}

#[test]
fn releasing_an_old_claim_never_releases_the_next_claim_on_the_sandbox() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire_idempotent(&owner, &request("gen-1", "lease-1", "sandbox-1", 500))
        .expect("first generation");
    manager
        .release_claim(&owner, "gen-1", "sandbox-1")
        .expect("release first generation");
    support::reconcile_absent(&manager);
    manager
        .acquire_idempotent(&owner, &request("gen-2", "lease-2", "sandbox-1", 500))
        .expect("second generation");

    manager
        .release_claim(&owner, "gen-1", "sandbox-1")
        .expect("a late retry of the first release");

    manager
        .active_lease(&owner, &target("lease-2", "sandbox-1"))
        .expect("the second generation still holds the sandbox");
}

#[test]
fn an_expired_authorization_cannot_release_a_claim() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 1_100);
    manager
        .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
        .expect("acquire");

    clock.set(1_100);
    let error = manager
        .release_claim(&owner, "key-1", "sandbox-1")
        .expect_err("expired authorization");

    assert_eq!(error.code(), ManagerErrorCode::ExpiredAuthorization);
    let renewed = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .active_lease(&renewed, &target("lease-1", "sandbox-1"))
        .expect("the refused release changed nothing");
}

#[test]
fn a_lease_is_found_by_its_id_only_by_its_owner_while_it_is_active() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let other_tenant = authorization("tenant-b", "workspace-a", "run-a");
    let acquired = manager
        .acquire_idempotent(&owner, &request("gen-1", "lease-1", "sandbox-1", 500))
        .expect("acquire");

    assert_eq!(
        manager.lease_by_id(&owner, "lease-1").expect("own lease"),
        acquired
    );
    for (caller, lease_id) in [(&other_tenant, "lease-1"), (&owner, "lease-unknown")] {
        let error = manager
            .lease_by_id(caller, lease_id)
            .expect_err("foreign and unknown leases look the same");
        assert_eq!(error.code(), ManagerErrorCode::NotFound);
    }

    manager
        .release_claim(&owner, "gen-1", "sandbox-1")
        .expect("release");
    let released = manager
        .lease_by_id(&owner, "lease-1")
        .expect_err("released lease");
    assert_eq!(released.code(), ManagerErrorCode::StaleLease);

    support::reconcile_absent(&manager);
    manager
        .acquire_idempotent(&owner, &request("gen-2", "lease-2", "sandbox-1", 500))
        .expect("next generation replaces the sandbox record");
    let superseded = manager
        .lease_by_id(&owner, "lease-1")
        .expect_err("superseded lease");
    assert_eq!(superseded.code(), ManagerErrorCode::StaleLease);
    let foreign = manager
        .lease_by_id(&other_tenant, "lease-1")
        .expect_err("superseded lease of another tenant");
    assert_eq!(foreign.code(), ManagerErrorCode::NotFound);
}

#[test]
fn an_expired_lease_is_stale_by_id() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    manager
        .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
        .expect("acquire");

    clock.set(1_500);
    let error = manager
        .lease_by_id(&owner, "lease-1")
        .expect_err("expired lease");

    assert_eq!(error.code(), ManagerErrorCode::StaleLease);
}

#[test]
fn renewal_keeps_a_claim_replayable_and_releasable_for_the_whole_lease() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let claim = request("key-1", "lease-1", "sandbox-1", 500);
    manager.acquire_idempotent(&owner, &claim).expect("acquire");

    // One renewal makes the lease outlive the key's original retention.
    clock.set(1_400);
    let renewed = manager
        .renew(
            &owner,
            &target("lease-1", "sandbox-1"),
            MAX_LEASE_DURATION_MS,
        )
        .expect("renew");
    clock.set(1_001 + IDEMPOTENCY_RETENTION_MS);
    assert!(renewed.expires_at_unix_ms > 1_001 + IDEMPOTENCY_RETENTION_MS);

    let replay = manager
        .acquire_idempotent(&owner, &claim)
        .expect("the key still names the renewed claim");
    assert_eq!(replay, renewed);
    manager
        .release_claim(&owner, "key-1", "sandbox-1")
        .expect("release");
    let error = manager
        .active_lease(&owner, &target("lease-1", "sandbox-1"))
        .expect_err("the key released the renewed lease");
    assert_eq!(error.code(), ManagerErrorCode::StaleLease);
}

#[test]
fn claim_operations_survive_a_restart() {
    let store = MemoryStateStore::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    {
        let manager =
            LeaseManager::open(store.clone(), FakeClock::new(1_000)).expect("open manager");
        manager
            .acquire_idempotent(&owner, &request("key-1", "lease-1", "sandbox-1", 500))
            .expect("acquire");
        manager
            .renew(&owner, &target("lease-1", "sandbox-1"), 900)
            .expect("renew");
    }

    let reopened = LeaseManager::open(store, FakeClock::new(1_100)).expect("reopen manager");
    let lease = reopened
        .lease_by_id(&owner, "lease-1")
        .expect("lease after restart");
    assert_eq!(lease.expires_at_unix_ms, 1_900);
    reopened
        .release_claim(&owner, "key-1", "sandbox-1")
        .expect("release after restart");
}

fn request(
    key: &str,
    lease_id: &str,
    sandbox_id: &str,
    duration_ms: u64,
) -> IdempotentAcquireRequest {
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.to_owned(),
        image: "image@sha256:111".to_owned(),
        scopes: Vec::new(),
    };
    IdempotentAcquireRequest::new(key, lease_id, spec, duration_ms).expect("request fixture")
}

fn target(lease_id: &str, sandbox_id: &str) -> LeaseTarget {
    LeaseTarget::new(lease_id, sandbox_id).expect("target fixture")
}
