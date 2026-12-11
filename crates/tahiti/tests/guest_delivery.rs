//! Each sandbox's guest credentials are delivered before it is created, its
//! guest is found only once it is ready, and the credentials are withdrawn
//! after it is reaped (ADR-058), through the real service over mutual TLS.

mod support;

use support::client::{ClientError, ClientErrorKind};
use support::{TestService, WORKLOAD_A, key, spec};
use tahiti_guest_channel::FS_READ_SCOPE;
use tahiti_protocol::{
    ErrorCode, FileReadRequest, LeaseRenewRequest, ProtocolVersion, SandboxState,
};

fn server_code(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (
        error.status().expect("status"),
        error.code().expect("server code"),
    )
}

fn read(sandbox: &str) -> FileReadRequest {
    FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        path: "missing".to_owned(),
        offset: 0,
        max_bytes: 1_024,
        scopes: vec![FS_READ_SCOPE.to_owned()],
    }
}

/// A read of a missing file that reached the guest is refused as invalid;
/// one that found no guest is an internal error.
const REACHED_GUEST: (u16, ErrorCode) = (400, ErrorCode::InvalidRequest);
const NO_GUEST: (u16, ErrorCode) = (500, ErrorCode::Internal);

#[tokio::test]
async fn no_sandbox_is_created_until_its_guest_bundle_is_delivered() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    service.guests.fail_deliveries(true);
    let error = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect_err("no bundle, no sandbox");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    assert_eq!(service.backend.creates(), 0);
    assert_eq!(service.guests.deliveries(), Vec::<String>::new());

    // The refused claim was released: reconciliation withdraws whatever the
    // lease was given and frees the sandbox ID for a retry.
    service.guests.fail_deliveries(false);
    service.service.reconcile().await.expect("reconcile");
    assert_eq!(service.guests.withdrawals().len(), 1);
    let claim = client
        .create_sandbox(&key("retry"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("the retry is delivered and created");
    assert_eq!(claim.state, SandboxState::Ready);
    assert_eq!(service.guests.deliveries(), vec![claim.lease_id.clone()]);
    assert_eq!(service.backend.creates(), 1);
}

#[tokio::test]
async fn a_pending_sandbox_has_no_guest_until_it_is_ready() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    service.backend.stay_pending(true);
    let pending = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    assert_eq!(pending.state, SandboxState::Pending);
    let error = client
        .read_file(&pending.lease_id, &read("sbx-1"))
        .await
        .expect_err("not ready");
    assert_eq!(server_code(&error), NO_GUEST);

    // A replay of the pending create delivers nothing new.
    client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("replay");
    assert_eq!(service.guests.deliveries(), vec![pending.lease_id.clone()]);

    service.backend.stay_pending(false);
    let ready = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("replay");
    assert_eq!(ready.state, SandboxState::Ready);
    let error = client
        .read_file(&ready.lease_id, &read("sbx-1"))
        .await
        .expect_err("the file is missing");
    assert_eq!(server_code(&error), REACHED_GUEST, "the guest was found");
    assert_eq!(service.guests.deliveries(), vec![ready.lease_id.clone()]);
}

#[tokio::test]
async fn renewal_rotates_the_guests_credentials() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    let renewal = LeaseRenewRequest {
        version: ProtocolVersion::current(),
        sandbox_id: "sbx-1".to_owned(),
    };
    client
        .renew_lease(&claim.lease_id, &renewal)
        .await
        .expect("renew");
    assert_eq!(
        service.guests.deliveries(),
        vec![claim.lease_id.clone(), claim.lease_id.clone()]
    );
    let error = client
        .read_file(&claim.lease_id, &read("sbx-1"))
        .await
        .expect_err("the file is missing");
    assert_eq!(server_code(&error), REACHED_GUEST);

    // A failed rotation keeps the current credentials.
    service.guests.fail_deliveries(true);
    client
        .renew_lease(&claim.lease_id, &renewal)
        .await
        .expect("renewal does not depend on rotation");
    let error = client
        .read_file(&claim.lease_id, &read("sbx-1"))
        .await
        .expect_err("the file is missing");
    assert_eq!(server_code(&error), REACHED_GUEST);
}

#[tokio::test]
async fn an_ended_leases_bundle_is_withdrawn_once_its_sandbox_is_reaped() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    assert_eq!(
        service.guests.withdrawals(),
        Vec::<String>::new(),
        "nothing is withdrawn while the sandbox may run"
    );

    service.guests.fail_withdrawals(true);
    assert!(
        service.service.reconcile().await.is_err(),
        "a failed withdrawal fails the cleanup"
    );
    assert_eq!(service.backend.reaps(), 1, "the sandbox itself was reaped");
    service.guests.fail_withdrawals(false);
    service.service.reconcile().await.expect("retried");
    assert_eq!(service.guests.withdrawals(), vec![claim.lease_id]);
    assert_eq!(service.backend.reaps(), 1);
}
