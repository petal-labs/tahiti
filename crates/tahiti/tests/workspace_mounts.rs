//! Each sandbox mounts its workspace's persistent volume, attached to its
//! lease before it is created and released only after it is reaped
//! (ADR-057), through the real service over mutual TLS.

mod support;

use support::client::{ClientError, ClientErrorKind};
use support::{Options, TestService, TestVolumes, WORKLOAD_A, WORKLOAD_B, key, spec, test_claim};
use tahiti_protocol::{ErrorCode, SandboxState};
use tahiti_workspace::VolumeAuditDecision;

/// The volume ID the service claims for workload A's workspace.
fn volume_of(volumes: &TestVolumes, decision: VolumeAuditDecision) -> String {
    volumes
        .audit
        .events()
        .expect("audit")
        .iter()
        .find(|event| event.decision() == decision && event.tenant() == "tenant-a")
        .map(|event| event.volume_id().to_owned())
        .expect("volume event")
}

async fn started(volumes: &TestVolumes) -> TestService {
    TestService::start_with(Options {
        volumes: Some(std::sync::Arc::clone(&volumes.volumes)),
        ..Options::default()
    })
    .await
}

fn server_code(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (
        error.status().expect("status"),
        error.code().expect("server code"),
    )
}

#[tokio::test]
async fn a_sandbox_mounts_its_workspace_volume_held_by_its_lease() {
    let volumes = TestVolumes::new();
    let service = started(&volumes).await;
    let claim = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("create");
    assert_eq!(claim.state, SandboxState::Ready);
    let volume = volume_of(&volumes, VolumeAuditDecision::AttachAuthorized);
    assert_eq!(
        service.backend.mounted(&claim.lease_id),
        test_claim(&volume),
        "the sandbox mounts exactly its workspace's claim"
    );
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(claim.lease_id.as_str())
    );

    // Another workspace gets its own volume.
    let other = service
        .client(WORKLOAD_B)
        .create_sandbox(&key("other"), &spec("sbx-b", &[]))
        .await
        .expect("create in workspace B");
    let mounted = service.backend.mounted(&other.lease_id).expect("mounted");
    assert_ne!(Some(mounted), test_claim(&volume));
}

#[tokio::test]
async fn a_second_sandbox_in_one_workspace_is_a_lease_conflict() {
    let volumes = TestVolumes::new();
    let service = started(&volumes).await;
    let client = service.client(WORKLOAD_A);
    let first = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("first sandbox");
    let error = client
        .create_sandbox(&key("second"), &spec("sbx-2", &[]))
        .await
        .expect_err("the workspace volume is held");
    assert_eq!(server_code(&error), (409, ErrorCode::LeaseConflict));
    assert_eq!(
        service.backend.creates(),
        1,
        "no second sandbox was created"
    );
    let volume = volume_of(&volumes, VolumeAuditDecision::AttachAuthorized);
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(first.lease_id.as_str())
    );

    // The refusal kept nothing: once the workspace is free, the refused
    // sandbox ID is claimed again with a new key.
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    service.service.reconcile().await.expect("reconcile");
    let retried = client
        .create_sandbox(&key("retry"), &spec("sbx-2", &[]))
        .await
        .expect("the refused sandbox ID is free again");
    assert_eq!(retried.state, SandboxState::Ready);
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(retried.lease_id.as_str())
    );
}

#[tokio::test]
async fn reconciliation_releases_the_volume_only_after_reaping_its_sandbox() {
    let volumes = TestVolumes::new();
    let service = started(&volumes).await;
    let client = service.client(WORKLOAD_A);
    let first = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("create");
    let volume = volume_of(&volumes, VolumeAuditDecision::AttachAuthorized);
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(first.lease_id.as_str()),
        "releasing the claim does not release the volume while the sandbox may run"
    );
    service.service.reconcile().await.expect("reconcile");
    assert_eq!(service.backend.reaps(), 1);
    assert_eq!(volumes.holder(&volume), None);

    let next = client
        .create_sandbox(&key("next"), &spec("sbx-2", &[]))
        .await
        .expect("the next sandbox gets the volume");
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(next.lease_id.as_str())
    );
}

#[tokio::test]
async fn a_failed_release_is_retried_until_it_lands() {
    let volumes = TestVolumes::new();
    let service = started(&volumes).await;
    let client = service.client(WORKLOAD_A);
    let first = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("create");
    let volume = volume_of(&volumes, VolumeAuditDecision::AttachAuthorized);
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");

    volumes.backend.fail();
    assert!(
        service.service.reconcile().await.is_err(),
        "a failed release fails the cleanup"
    );
    assert_eq!(service.backend.reaps(), 1, "the sandbox itself was reaped");
    volumes.backend.recover();
    assert_eq!(
        volumes.holder(&volume).as_deref(),
        Some(first.lease_id.as_str())
    );

    // The retried cleanup finds the sandbox gone and releases the volume.
    service.service.reconcile().await.expect("retried");
    assert_eq!(volumes.holder(&volume), None);
    assert_eq!(service.backend.reaps(), 1);
}

#[tokio::test]
async fn volume_uncertainty_starts_no_sandbox() {
    let volumes = TestVolumes::new();
    let service = started(&volumes).await;
    volumes.backend.fail();
    let error = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect_err("volume outage");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    assert_eq!(service.backend.creates(), 0);

    volumes.backend.recover();
    volumes.audit.fail();
    let error = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("second"), &spec("sbx-2", &[]))
        .await
        .expect_err("volume audit outage");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    assert_eq!(service.backend.creates(), 0);
}

#[tokio::test]
async fn without_volumes_a_sandbox_keeps_an_ephemeral_workspace() {
    let service = TestService::start().await;
    let claim = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("create");
    assert!(service.backend.created(&claim.lease_id));
    assert_eq!(service.backend.mounted(&claim.lease_id), None);
}

#[tokio::test]
async fn a_lease_that_ends_during_its_create_never_keeps_a_sandbox_or_its_volume() {
    let volumes = TestVolumes::new();
    let service = std::sync::Arc::new(started(&volumes).await);
    let gate = service.backend.hold_creates();
    let creating = {
        let service = std::sync::Arc::clone(&service);
        tokio::spawn(async move {
            service
                .client(WORKLOAD_A)
                .create_sandbox(&key("first"), &spec("sbx-1", &[]))
                .await
        })
    };
    assert!(
        support::eventually(std::time::Duration::from_secs(5), || service
            .backend
            .waiting()
            == 1)
        .await,
        "the create is in flight with its volume attached"
    );
    let volume = volume_of(&volumes, VolumeAuditDecision::AttachAuthorized);

    // The lease ends, and reconciliation finds no sandbox yet: it releases
    // the volume.
    service
        .client(WORKLOAD_A)
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    service.service.reconcile().await.expect("reconcile");
    assert_eq!(volumes.holder(&volume), None);

    // The create then lands on an ended lease: its sandbox is reaped.
    gate.notify_one();
    let error = creating.await.expect("task").expect_err("the lease ended");
    assert_eq!(server_code(&error).1, ErrorCode::StaleLease);
    assert_eq!(
        service.backend.running(),
        0,
        "no sandbox outlives its lease"
    );
    assert_eq!(service.backend.reaps(), 1);
    assert_eq!(volumes.holder(&volume), None);
}
