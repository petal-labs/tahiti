mod support;

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use serde_json::json;
use support::*;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverErrorCode, DriverFuture, FakeSandboxDriver, LeasedSandboxDriver,
    SandboxDriver, SandboxTarget, WorkspaceMount,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};
use tahiti_supply_chain::{
    AdmissionAuditDecision, AdmissionErrorCode, AdmittedSandboxDriver, AttestationFuture,
    AttestationSource, ImageReference,
};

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

fn authorization() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/unit",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("binding")
    .context()
    .clone()
}

fn spec(image: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        image: image.to_owned(),
        scopes: Vec::new(),
    }
}

fn target() -> SandboxTarget {
    SandboxTarget::new(ProtocolVersion::current(), "sandbox-1".to_owned()).expect("target")
}

/// Serves attestations for one digest, or fails like an unreachable registry.
struct Registry {
    digest: String,
    attestations: Vec<Vec<u8>>,
    unavailable: bool,
    fetched: Mutex<Vec<String>>,
}

impl Registry {
    fn new(attestations: Vec<Vec<u8>>) -> Self {
        Self {
            digest: DIGEST.to_owned(),
            attestations,
            unavailable: false,
            fetched: Mutex::new(Vec::new()),
        }
    }
}

impl AttestationSource for Registry {
    fn attestations<'a>(
        &'a self,
        reference: &'a ImageReference,
        _cancellation: &'a CancellationToken,
    ) -> AttestationFuture<'a> {
        Box::pin(async move {
            self.fetched
                .lock()
                .expect("fetched")
                .push(reference.digest().to_owned());
            if self.unavailable {
                return Err(());
            }
            Ok(if reference.digest() == self.digest {
                self.attestations.clone()
            } else {
                Vec::new()
            })
        })
    }
}

/// Counts leased creates, standing in for the Kubernetes driver, and
/// records the workspace claims it was asked to mount.
#[derive(Default)]
struct Leased {
    creates: AtomicUsize,
    mounts: Mutex<Vec<String>>,
}

impl LeasedSandboxDriver for Leased {
    fn create_leased<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        _lease_id: &'a str,
        _cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.creates.fetch_add(1, Ordering::SeqCst);
            Ok(tahiti_protocol::SandboxStatus {
                version: spec.version,
                sandbox_id: spec.sandbox_id.clone(),
                state: SandboxState::Pending,
            })
        })
    }

    fn create_leased_with_workspace<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        workspace: &'a WorkspaceMount,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        self.mounts
            .lock()
            .expect("mounts")
            .push(workspace.claim().to_owned());
        self.create_leased(authorization, spec, lease_id, cancellation)
    }
}

#[test]
fn an_approved_signed_digest_starts_through_the_driver() {
    let fixture = fixture();
    let registry = Arc::new(Registry::new(attestations(DIGEST)));
    let driver = AdmittedSandboxDriver::new(
        FakeSandboxDriver::new(),
        fixture.admission.clone(),
        registry.clone(),
    );
    let cancellation = CancellationToken::new();
    let created = block_on(driver.create(&authorization(), &spec(&image()), &cancellation))
        .expect("an approved signed digest starts");
    assert_eq!(created.state, SandboxState::Pending);
    assert_eq!(*registry.fetched.lock().expect("fetched"), [DIGEST]);
    assert_eq!(
        fixture.audit.events().expect("audit")[0].decision(),
        AdmissionAuditDecision::Admitted
    );

    let leased = AdmittedSandboxDriver::new(Leased::default(), fixture.admission.clone(), registry);
    block_on(leased.create_leased(&authorization(), &spec(&image()), "lease-1", &cancellation))
        .expect("leased creates are admitted too");
    assert_eq!(leased.inner().creates.load(Ordering::SeqCst), 1);
}

#[test]
fn a_rejected_image_never_reaches_the_driver() {
    let fixture = fixture();
    let cancellation = CancellationToken::new();
    for (image, attestations) in [
        (format!("{REPOSITORY}:latest"), attestations(DIGEST)),
        (image(), Vec::new()),
        (
            image(),
            vec![
                envelope(1, TRUSTED, &provenance(DIGEST, BUILDER)),
                envelope(1, TRUSTED, &sbom(DIGEST)),
                envelope(
                    1,
                    TRUSTED,
                    &scan(DIGEST, SCANNED, &[("CVE-2026-9999", "CRITICAL")]),
                ),
            ],
        ),
    ] {
        let leased = AdmittedSandboxDriver::new(
            Leased::default(),
            fixture.admission.clone(),
            Arc::new(Registry::new(attestations)),
        );
        let error = block_on(leased.create_leased(
            &authorization(),
            &spec(&image),
            "lease-1",
            &cancellation,
        ))
        .expect_err("rejected");
        assert_eq!(error.code(), DriverErrorCode::ImageRejected);
        assert_eq!(error.to_string(), "sandbox image is not admitted");
        assert_eq!(leased.inner().creates.load(Ordering::SeqCst), 0, "{image}");
    }
}

#[test]
fn unavailable_attestations_and_cancellation_fail_closed() {
    let fixture = fixture();
    let mut registry = Registry::new(attestations(DIGEST));
    registry.unavailable = true;
    let driver = AdmittedSandboxDriver::new(
        Leased::default(),
        fixture.admission.clone(),
        Arc::new(registry),
    );
    let error = block_on(driver.create_leased(
        &authorization(),
        &spec(&image()),
        "lease-1",
        &CancellationToken::new(),
    ))
    .expect_err("unavailable attestations");
    assert_eq!(error.code(), DriverErrorCode::ImageRejected);
    assert_eq!(driver.inner().creates.load(Ordering::SeqCst), 0);
    let events = fixture.audit.events().expect("audit");
    assert_eq!(
        events
            .last()
            .and_then(tahiti_supply_chain::AdmissionAuditEvent::reason),
        Some(AdmissionErrorCode::AttestationsUnavailable)
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let registry = Arc::new(Registry::new(attestations(DIGEST)));
    let driver = AdmittedSandboxDriver::new(
        Leased::default(),
        fixture.admission.clone(),
        registry.clone(),
    );
    let error =
        block_on(driver.create_leased(&authorization(), &spec(&image()), "lease-1", &cancelled))
            .expect_err("cancelled");
    assert_eq!(error.code(), DriverErrorCode::Cancelled);
    assert!(
        registry.fetched.lock().expect("fetched").is_empty(),
        "nothing is fetched once cancelled"
    );
    assert_eq!(driver.inner().creates.load(Ordering::SeqCst), 0);
}

#[test]
fn revocation_never_blocks_status_or_cleanup() {
    let fixture = fixture();
    let driver = AdmittedSandboxDriver::new(
        FakeSandboxDriver::new(),
        fixture.admission.clone(),
        Arc::new(Registry::new(attestations(DIGEST))),
    );
    let cancellation = CancellationToken::new();
    block_on(driver.create(&authorization(), &spec(&image()), &cancellation)).expect("admitted");

    let mut revoked = policy_document(2);
    revoked["revoked_digests"] = json!([DIGEST]);
    fixture
        .admission
        .update_policy(policy(&revoked))
        .expect("revoke");

    let error = block_on(driver.create(&authorization(), &spec(&image()), &cancellation))
        .expect_err("a revoked digest cannot start again");
    assert_eq!(error.code(), DriverErrorCode::ImageRejected);
    block_on(driver.status(&authorization(), &target(), &cancellation))
        .expect("status still works");
    let stopped = block_on(driver.destroy(&authorization(), &target(), &cancellation))
        .expect("a revoked image's sandbox can always be destroyed");
    assert_eq!(stopped.state, SandboxState::Stopped);
}

#[test]
fn a_workspace_mount_is_admitted_before_the_driver_sees_it() {
    let fixture = fixture();
    let cancellation = CancellationToken::new();
    let mount = WorkspaceMount::new("tahiti-ws-0123456789abcdef0123456789abcdef").expect("mount");
    let rejected = AdmittedSandboxDriver::new(
        Leased::default(),
        fixture.admission.clone(),
        Arc::new(Registry::new(Vec::new())),
    );
    let error = block_on(rejected.create_leased_with_workspace(
        &authorization(),
        &spec(&image()),
        "lease-1",
        &mount,
        &cancellation,
    ))
    .expect_err("unsigned");
    assert_eq!(error.code(), DriverErrorCode::ImageRejected);
    assert!(rejected.inner().mounts.lock().expect("mounts").is_empty());
    assert_eq!(rejected.inner().creates.load(Ordering::SeqCst), 0);

    let admitted = AdmittedSandboxDriver::new(
        Leased::default(),
        fixture.admission.clone(),
        Arc::new(Registry::new(attestations(DIGEST))),
    );
    block_on(admitted.create_leased_with_workspace(
        &authorization(),
        &spec(&image()),
        "lease-1",
        &mount,
        &cancellation,
    ))
    .expect("admitted with its workspace");
    assert_eq!(
        *admitted.inner().mounts.lock().expect("mounts"),
        ["tahiti-ws-0123456789abcdef0123456789abcdef"]
    );
}
