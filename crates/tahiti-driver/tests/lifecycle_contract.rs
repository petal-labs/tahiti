use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverErrorCode, DriverRegistry, FakeSandboxDriver, SandboxDriver,
    SandboxTarget,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

#[test]
fn fake_driver_passes_the_lifecycle_contract() {
    let driver = FakeSandboxDriver::new();
    let cancellation = CancellationToken::new();
    let authorization = authorization("tenant-a", "workspace-a", "run-a");
    let spec = spec("sandbox-1", "image@sha256:111");
    let target = target("sandbox-1");

    let created =
        block_on(driver.create(&authorization, &spec, &cancellation)).expect("create must succeed");
    assert_eq!(created.state, SandboxState::Pending);
    assert_eq!(
        block_on(driver.status(&authorization, &target, &cancellation))
            .expect("status must succeed"),
        created
    );

    let ready = block_on(driver.transition(&target, SandboxState::Ready, &cancellation))
        .expect("fake transition must succeed");
    assert_eq!(ready.state, SandboxState::Ready);
    assert_eq!(
        block_on(driver.status(&authorization, &target, &cancellation))
            .expect("status must be repeatable"),
        ready
    );

    let stopped = block_on(driver.destroy(&authorization, &target, &cancellation))
        .expect("destroy must succeed");
    assert_eq!(stopped.state, SandboxState::Stopped);
    assert_eq!(
        block_on(driver.destroy(&authorization, &target, &cancellation))
            .expect("destroy must be idempotent"),
        stopped
    );
}

#[test]
fn create_is_idempotent_only_for_the_same_specification() {
    let driver = FakeSandboxDriver::new();
    let cancellation = CancellationToken::new();
    let authorization = authorization("tenant-a", "workspace-a", "run-a");
    let original = spec("sandbox-1", "image@sha256:111");

    let first = block_on(driver.create(&authorization, &original, &cancellation))
        .expect("create must succeed");
    let repeated = block_on(driver.create(&authorization, &original, &cancellation))
        .expect("retry must succeed");
    assert_eq!(first, repeated);

    let error = block_on(driver.create(
        &authorization,
        &spec("sandbox-1", "image@sha256:222"),
        &cancellation,
    ))
    .expect_err("conflicting spec must fail");
    assert_eq!(error.code(), DriverErrorCode::Conflict);
    assert_eq!(error.envelope().version, ProtocolVersion::current());
}

#[test]
fn cancellation_fails_before_mutating_state() {
    let driver = FakeSandboxDriver::new();
    let cancellation = CancellationToken::new();
    let authorization = authorization("tenant-a", "workspace-a", "run-a");
    cancellation.cancel();

    let error = block_on(driver.create(
        &authorization,
        &spec("sandbox-1", "image@sha256:111"),
        &cancellation,
    ))
    .expect_err("cancelled create must fail");
    assert_eq!(error.code(), DriverErrorCode::Cancelled);

    let active = CancellationToken::new();
    let missing = block_on(driver.status(&authorization, &target("sandbox-1"), &active))
        .expect_err("cancelled create must not persist state");
    assert_eq!(missing.code(), DriverErrorCode::NotFound);
}

#[test]
fn cancellation_and_invalid_transitions_preserve_observed_state() {
    let driver = FakeSandboxDriver::new();
    let active = CancellationToken::new();
    let target = target("sandbox-1");
    let authorization = authorization("tenant-a", "workspace-a", "run-a");
    block_on(driver.create(
        &authorization,
        &spec("sandbox-1", "image@sha256:111"),
        &active,
    ))
    .expect("create must succeed");

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = block_on(driver.transition(&target, SandboxState::Ready, &cancelled))
        .expect_err("cancelled transition must fail");
    assert_eq!(error.code(), DriverErrorCode::Cancelled);
    let pending =
        block_on(driver.status(&authorization, &target, &active)).expect("status must succeed");
    assert_eq!(pending.state, SandboxState::Pending);

    block_on(driver.transition(&target, SandboxState::Ready, &active))
        .expect("pending to ready must succeed");
    let invalid = block_on(driver.transition(&target, SandboxState::Pending, &active))
        .expect_err("ready to pending must fail");
    assert_eq!(invalid.code(), DriverErrorCode::InvalidTransition);
    let ready =
        block_on(driver.status(&authorization, &target, &active)).expect("status must succeed");
    assert_eq!(ready.state, SandboxState::Ready);
}

#[test]
fn invalid_specs_and_incompatible_targets_are_rejected() {
    let driver = FakeSandboxDriver::new();
    let authorization = authorization("tenant-a", "workspace-a", "run-a");
    let error = block_on(driver.create(
        &authorization,
        &spec("../sandbox", "image@sha256:111"),
        &CancellationToken::new(),
    ))
    .expect_err("invalid sandbox identifier must fail");
    assert_eq!(error.code(), DriverErrorCode::InvalidRequest);

    let incompatible = SandboxTarget::new(
        ProtocolVersion { major: 2, minor: 0 },
        "sandbox-1".to_owned(),
    )
    .expect_err("incompatible target version must fail");
    assert_eq!(incompatible.code(), DriverErrorCode::InvalidRequest);
}

#[test]
fn unknown_and_invalid_driver_names_fail_closed() {
    let registry = DriverRegistry::empty();
    let unknown = resolve_error(&registry, "missing");
    assert_eq!(unknown.code(), DriverErrorCode::UnknownDriver);
    assert!(!unknown.to_string().contains("missing"));

    let invalid = resolve_error(&registry, "../driver");
    assert_eq!(invalid.code(), DriverErrorCode::InvalidRequest);
}

#[test]
fn configured_driver_can_be_resolved_without_runtime_models() {
    let fake = Arc::new(FakeSandboxDriver::new());
    let registry = DriverRegistry::single("fake", fake).expect("valid registry must build");
    let driver = registry
        .resolve("fake")
        .expect("configured driver must resolve");
    let status = block_on(driver.create(
        &authorization("tenant-a", "workspace-a", "run-a"),
        &spec("sandbox-1", "image@sha256:111"),
        &CancellationToken::new(),
    ))
    .expect("resolved driver must work");
    assert_eq!(status.state, SandboxState::Pending);
}

#[test]
fn lifecycle_operations_are_scoped_to_authenticated_ownership() {
    let driver = FakeSandboxDriver::new();
    let active = CancellationToken::new();
    let owner = authorization("tenant-a", "workspace-a", "run-a");
    let other = authorization("tenant-b", "workspace-b", "run-b");
    let target = target("sandbox-1");

    block_on(driver.create(&owner, &spec("sandbox-1", "image@sha256:111"), &active))
        .expect("owner create must succeed");

    for result in [
        block_on(driver.status(&other, &target, &active)),
        block_on(driver.destroy(&other, &target, &active)),
    ] {
        let error = result.expect_err("different ownership must fail closed");
        assert_eq!(error.code(), DriverErrorCode::NotFound);
        assert!(!error.to_string().contains("tenant-a"));
    }
}

#[test]
fn trait_exposes_only_lifecycle_operations() {
    let source = include_str!("../src/driver.rs");
    let methods = source
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("fn "))
        .map(|line| line.split(['(', '<']).next().expect("method declaration"))
        .collect::<Vec<_>>();
    assert_eq!(methods, ["fn create", "fn status", "fn destroy"]);
}

fn spec(sandbox_id: &str, image: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.to_owned(),
        image: image.to_owned(),
        scopes: Vec::new(),
    }
}

fn target(sandbox_id: &str) -> SandboxTarget {
    SandboxTarget::new(ProtocolVersion::current(), sandbox_id.to_owned())
        .expect("target fixture must be valid")
}

fn authorization(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    IdentityBinding::new("spiffe://tahiti.test/workload/unit", tenant, workspace, run)
        .expect("authorization fixture must be valid")
        .context()
        .clone()
}

fn resolve_error(registry: &DriverRegistry, name: &str) -> tahiti_driver::DriverError {
    match registry.resolve(name) {
        Ok(_driver) => panic!("driver resolution must fail"),
        Err(error) => error,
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
