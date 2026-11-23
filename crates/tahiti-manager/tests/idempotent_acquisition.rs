mod support;

use tahiti_auth::IdentityBinding;
use tahiti_manager::{
    FakeClock, IDEMPOTENCY_RETENTION_MS, IdempotentAcquireRequest, LeaseManager, LeaseRequest,
    LeaseTarget, ManagerErrorCode, MemoryStateStore,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};

use support::authorization_until;

#[test]
fn repeating_the_same_request_returns_the_same_lease() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    let request = request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 500);

    let first = manager
        .acquire_idempotent(&owner, &request)
        .expect("first acquisition");
    let replay = manager
        .acquire_idempotent(&owner, &request)
        .expect("idempotent replay");

    assert_eq!(replay, first);
}

#[test]
fn changed_spec_and_changed_run_conflict_with_the_recorded_key() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    let other_run = authorization_until("tenant-a", "workspace-a", "run-b", 10_000);
    manager
        .acquire_idempotent(
            &owner,
            &request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 500),
        )
        .expect("first acquisition");

    for error in [
        manager
            .acquire_idempotent(
                &owner,
                &request("key-1", "lease-1", "sandbox-1", "image@sha256:222", 500),
            )
            .expect_err("changed spec must conflict"),
        manager
            .acquire_idempotent(
                &other_run,
                &request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 500),
            )
            .expect_err("different run must not replay the key"),
    ] {
        assert_eq!(error.code(), ManagerErrorCode::Conflict);
    }
}

#[test]
fn terminal_conflict_is_durable_even_after_resource_state_changes() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 10_000);
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-active", "sandbox-1", 500).expect("lease request"),
        )
        .expect("occupy sandbox");
    let request = request(
        "key-conflict",
        "lease-new",
        "sandbox-1",
        "image@sha256:111",
        500,
    );

    let first = manager
        .acquire_idempotent(&owner, &request)
        .expect_err("active sandbox must conflict");
    assert_eq!(first.code(), ManagerErrorCode::Conflict);
    manager
        .release(
            &owner,
            &LeaseTarget::new("lease-active", "sandbox-1").expect("target"),
        )
        .expect("release original lease");
    let replay = manager
        .acquire_idempotent(&owner, &request)
        .expect_err("terminal conflict must be replayed");
    assert_eq!(replay.code(), ManagerErrorCode::Conflict);
}

#[test]
fn the_same_key_is_independently_scoped_by_tenant_and_workspace() {
    let manager =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(1_000)).expect("open manager");
    let fixtures = [
        (
            authorization_until("tenant-a", "workspace-a", "run-a", 10_000),
            request(
                "shared-key",
                "lease-a",
                "sandbox-a",
                "image@sha256:111",
                500,
            ),
        ),
        (
            authorization_until("tenant-a", "workspace-b", "run-a", 10_000),
            request(
                "shared-key",
                "lease-b",
                "sandbox-b",
                "image@sha256:222",
                500,
            ),
        ),
        (
            authorization_until("tenant-b", "workspace-a", "run-a", 10_000),
            request(
                "shared-key",
                "lease-c",
                "sandbox-c",
                "image@sha256:333",
                500,
            ),
        ),
    ];

    for (owner, request) in &fixtures {
        let lease = manager
            .acquire_idempotent(owner, request)
            .expect("scoped acquisition");
        assert_eq!(lease.lease_id, request.lease_id());
    }
}

#[test]
fn an_expired_authorization_cannot_replay_a_recorded_result() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 1_100);
    let request = request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 500);
    manager
        .acquire_idempotent(&owner, &request)
        .expect("initial authorization is valid");

    clock.set(1_100);
    let error = manager
        .acquire_idempotent(&owner, &request)
        .expect_err("expired authorization must not replay");
    assert_eq!(error.code(), ManagerErrorCode::ExpiredAuthorization);

    let unbounded = IdentityBinding::new(
        "spiffe://tahiti.test/workload/unit",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("policy binding")
    .context()
    .clone();
    let missing_expiry = manager
        .acquire_idempotent(&unbounded, &request)
        .expect_err("unbound policy context must not replay");
    assert_eq!(
        missing_expiry.code(),
        ManagerErrorCode::ExpiredAuthorization
    );
}

#[test]
fn key_can_be_reused_as_a_new_request_after_retention_expires() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", u64::MAX);
    manager
        .acquire_idempotent(
            &owner,
            &request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 100),
        )
        .expect("first acquisition");

    clock.set(1_000 + IDEMPOTENCY_RETENTION_MS);
    support::reconcile_absent(&manager);
    let replacement = manager
        .acquire_idempotent(
            &owner,
            &request("key-1", "lease-2", "sandbox-1", "image@sha256:222", 100),
        )
        .expect("expired key is a new request");
    assert_eq!(replacement.lease_id, "lease-2");
}

#[test]
fn idempotency_key_and_spec_are_bounded_validated_and_redacted() {
    let private_key = "private/key/value";
    let error = IdempotentAcquireRequest::new(
        private_key,
        "lease-1",
        spec("sandbox-1", "image@sha256:111"),
        500,
    )
    .expect_err("invalid key must fail");
    assert_eq!(error.code(), ManagerErrorCode::InvalidRequest);
    assert!(!format!("{error:?}").contains(private_key));

    let oversized = "a".repeat(129);
    assert!(
        IdempotentAcquireRequest::new(
            &oversized,
            "lease-1",
            spec("sandbox-1", "image@sha256:111"),
            500,
        )
        .is_err()
    );
    assert!(
        IdempotentAcquireRequest::new(
            "key-1",
            "lease-1",
            spec("../sandbox", "image@sha256:111"),
            500,
        )
        .is_err()
    );

    let request = request(
        "private-key",
        "private-lease",
        "private-sandbox",
        "private-image@sha256:111",
        500,
    );
    let rendered = format!("{request:?}");
    assert_eq!(rendered, "IdempotentAcquireRequest { redacted: true }");
    assert!(!rendered.contains("private"));
}

#[test]
fn retention_overflow_does_not_commit_the_acquisition() {
    let clock = FakeClock::new(u64::MAX - 1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", u64::MAX);
    let request = request("key-1", "lease-1", "sandbox-1", "image@sha256:111", 100);

    let error = manager
        .acquire_idempotent(&owner, &request)
        .expect_err("retention overflow must fail");
    assert_eq!(error.code(), ManagerErrorCode::InvalidRequest);
    let status = manager
        .status(
            &owner,
            &LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
        )
        .expect_err("failed acquisition must not mutate state");
    assert_eq!(status.code(), ManagerErrorCode::NotFound);
}

#[test]
fn a_leases_spec_is_found_only_by_its_owner_while_it_is_active() {
    let clock = FakeClock::new(1_000);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("open manager");
    let owner = authorization_until("tenant-a", "workspace-a", "run-a", 100_000);
    let other = authorization_until("tenant-b", "workspace-b", "run-b", 100_000);
    let mut scoped = spec("sandbox-1", "image@sha256:111");
    scoped.scopes = vec!["network.egress".to_owned()];
    manager
        .acquire_idempotent(
            &owner,
            &IdempotentAcquireRequest::new("key-1", "lease-1", scoped.clone(), 500)
                .expect("request"),
        )
        .expect("acquire");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");

    assert_eq!(
        manager.lease_spec(&owner, &target).expect("spec"),
        Some(scoped)
    );
    assert_eq!(manager.lease_spec(&other, &target).expect("foreign"), None);
    let elsewhere = LeaseTarget::new("lease-2", "sandbox-1").expect("target");
    assert_eq!(
        manager.lease_spec(&owner, &elsewhere).expect("other lease"),
        None
    );

    // A renewal keeps it; an ended lease has none.
    clock.set(1_400);
    manager.renew(&owner, &target, 500).expect("renew");
    clock.set(1_800);
    assert!(manager.lease_spec(&owner, &target).expect("spec").is_some());
    manager.release(&owner, &target).expect("release");
    assert_eq!(manager.lease_spec(&owner, &target).expect("released"), None);
}

fn request(
    key: &str,
    lease_id: &str,
    sandbox_id: &str,
    image: &str,
    duration_ms: u64,
) -> IdempotentAcquireRequest {
    IdempotentAcquireRequest::new(key, lease_id, spec(sandbox_id, image), duration_ms)
        .expect("acquisition request fixture")
}

fn spec(sandbox_id: &str, image: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.to_owned(),
        image: image.to_owned(),
        scopes: Vec::new(),
    }
}
