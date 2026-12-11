//! A sandbox that asks for `network.egress` gets it only when its identity
//! has egress rules: its grant is registered with the proxy before its bundle
//! is delivered, rotated with the lease, and revoked when the lease ends
//! (ADR-059), through the real service over mutual TLS.

mod support;

use support::client::{ClientError, ClientErrorKind};
use support::{Options, PROXY, TestService, WORKLOAD_A, WORKLOAD_B, key, spec};
use tahiti_guest_channel::{EGRESS_SCOPE, FS_READ_SCOPE};
use tahiti_manager::MemoryStateStore;
use tahiti_protocol::{ErrorCode, LeaseRenewRequest, ProtocolVersion, SandboxState};

fn server_code(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (
        error.status().expect("status"),
        error.code().expect("server code"),
    )
}

fn renewal(sandbox: &str) -> LeaseRenewRequest {
    LeaseRenewRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
    }
}

#[tokio::test]
async fn a_granted_sandboxs_grant_is_registered_before_its_bundle_is_delivered() {
    let service = TestService::start().await;
    let claim = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    assert_eq!(claim.state, SandboxState::Ready);

    let registered = service.grants.registered();
    assert_eq!(registered.len(), 1);
    let grant = &registered[0];
    assert_eq!(grant.target().lease_id(), claim.lease_id);
    assert_eq!(grant.authorization().tenant(), "tenant-a");
    let bundle = service.guests.bundle(&claim.lease_id).expect("bundle");
    assert_eq!(bundle.egress_proxy(), Some(PROXY.parse().expect("proxy")));
    assert_eq!(
        bundle.egress_identity().expect("identity").name(),
        grant.name()
    );
    assert!(bundle.egress_interception_authority_pem().is_some());
}

#[tokio::test]
async fn a_sandbox_that_does_not_ask_gets_no_egress() {
    let service = TestService::start().await;
    let claim = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    assert!(service.grants.registered().is_empty());
    let bundle = service.guests.bundle(&claim.lease_id).expect("bundle");
    assert!(bundle.egress_identity().is_none());
    assert_eq!(bundle.egress_proxy(), None);
}

#[tokio::test]
async fn an_identity_without_egress_rules_is_refused_and_keeps_nothing() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_B);
    let error = client
        .create_sandbox(&key("first"), &spec("sbx-b", &[EGRESS_SCOPE]))
        .await
        .expect_err("no rules, no egress");
    assert_eq!(server_code(&error), (403, ErrorCode::Forbidden));
    assert_eq!(service.backend.creates(), 0);
    assert_eq!(service.guests.deliveries(), Vec::<String>::new());
    assert!(service.grants.registered().is_empty());
    // Nothing was claimed: the same sandbox without egress is created at once.
    client
        .create_sandbox(&key("second"), &spec("sbx-b", &[FS_READ_SCOPE]))
        .await
        .expect("the sandbox ID is free");
}

#[tokio::test]
async fn without_a_proxy_no_sandbox_gets_egress() {
    let service = TestService::start_with(Options {
        egress: false,
        ..Options::default()
    })
    .await;
    let error = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect_err("no proxy, no egress");
    assert_eq!(server_code(&error), (403, ErrorCode::Forbidden));
    assert_eq!(service.backend.creates(), 0);
}

#[tokio::test]
async fn a_failed_registration_delivers_nothing_and_creates_nothing() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    service.grants.fail(true);
    let error = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect_err("no registered grant, no sandbox");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    assert_eq!(service.backend.creates(), 0);
    assert_eq!(service.guests.deliveries(), Vec::<String>::new());

    // The refused claim was released, so a retry once the proxy is back
    // registers, delivers, and creates.
    service.grants.fail(false);
    service.service.reconcile().await.expect("reconcile");
    let claim = client
        .create_sandbox(&key("retry"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("retry");
    assert_eq!(claim.state, SandboxState::Ready);
    assert_eq!(service.grants.registered().len(), 1);
}

#[tokio::test]
async fn a_failed_first_delivery_revokes_the_grant_it_registered() {
    let service = TestService::start().await;
    service.guests.fail_deliveries(true);
    let error = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect_err("no bundle, no sandbox");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    let registered = service.grants.registered();
    assert_eq!(registered.len(), 1);
    assert_eq!(
        service.grants.revoked(),
        vec![registered[0].name().to_owned()]
    );
}

#[tokio::test]
async fn renewal_rotates_the_grant_and_keeps_the_interception_authority() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    let first = service.guests.bundle(&claim.lease_id).expect("bundle");
    client
        .renew_lease(&claim.lease_id, &renewal("sbx-1"))
        .await
        .expect("renew");
    let registered = service.grants.registered();
    assert_eq!(registered.len(), 2);
    assert_eq!(registered[0].name(), registered[1].name());
    let second = service.guests.bundle(&claim.lease_id).expect("bundle");
    assert_eq!(
        second.egress_interception_authority_pem(),
        first.egress_interception_authority_pem(),
    );

    // A failed registration on renewal keeps the guest's current grant.
    service.grants.fail(true);
    client
        .renew_lease(&claim.lease_id, &renewal("sbx-1"))
        .await
        .expect("the lease is still renewed");
    assert_eq!(service.grants.registered().len(), 2);
    assert_eq!(service.grants.revoked(), Vec::<String>::new());
}

#[tokio::test]
async fn release_revokes_the_grant() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    client
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    let name = service.grants.registered()[0].name().to_owned();
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    assert_eq!(service.grants.revoked(), vec![name]);
}

#[tokio::test]
async fn an_expired_leases_grant_is_revoked_by_reconciliation() {
    let service = TestService::start_with(Options {
        lease_duration_ms: 1_000,
        ..Options::default()
    })
    .await;
    service
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    let name = service.grants.registered()[0].name().to_owned();
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    service.service.reconcile().await.expect("reconcile");
    assert_eq!(service.grants.revoked(), vec![name]);
}

#[tokio::test]
async fn after_a_restart_a_renewal_still_grants_egress() {
    let store = MemoryStateStore::new();
    let before = TestService::start_with(Options {
        store: Some(store.clone()),
        ..Options::default()
    })
    .await;
    let claim = before
        .client(WORKLOAD_A)
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    drop(before);

    // The new process has none of the old credentials, but the lease's own
    // record says it asked for egress.
    let after = TestService::start_with(Options {
        store: Some(store),
        ..Options::default()
    })
    .await;
    after
        .client(WORKLOAD_A)
        .renew_lease(&claim.lease_id, &renewal("sbx-1"))
        .await
        .expect("renew");
    assert_eq!(after.grants.registered().len(), 1);
    assert!(
        after
            .guests
            .bundle(&claim.lease_id)
            .expect("bundle")
            .egress_identity()
            .is_some()
    );
}

/// Sends `CONNECT host:443` through `forwarder` and returns the status line.
async fn connect_through(forwarder: std::net::SocketAddr, host: &str) -> String {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(forwarder)
        .await
        .expect("forwarder");
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .expect("head");
    let mut status = String::new();
    tokio::io::BufReader::new(stream)
        .read_line(&mut status)
        .await
        .expect("status");
    status.trim_end().to_owned()
}

#[tokio::test]
async fn the_real_proxy_admits_the_delivered_identity_only_while_its_lease_lives() {
    use std::sync::Arc;

    use tahiti::EgressGrants;
    use tahiti_egress::{
        DenyAll, EgressAuditEvent, EgressDecision, EgressProxy, MemoryEgressAuditSink,
    };
    use tahiti_guest_channel::EgressForwarder;
    use tahiti_manager::SystemClock;

    let service = TestService::start_with(Options {
        egress: false,
        ..Options::default()
    })
    .await;
    let audit = Arc::new(MemoryEgressAuditSink::new());
    let proxy = EgressProxy::new(
        &service.service.proxy_identity().expect("proxy identity"),
        service.service.leases(),
        Arc::new(DenyAll),
        Arc::clone(&audit) as _,
        SystemClock,
    )
    .expect("proxy");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = proxy.clone();
    tokio::spawn(async move { serving.serve(listener).await });
    service
        .service
        .attach_egress(Arc::new(proxy) as Arc<dyn EgressGrants>, address)
        .expect("attach");

    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[EGRESS_SCOPE]))
        .await
        .expect("create");
    let bundle = service.guests.bundle(&claim.lease_id).expect("bundle");
    assert_eq!(bundle.egress_proxy(), Some(address));
    let forwarder = EgressForwarder::new(&bundle, SystemClock);
    let local = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let forwarding = local.local_addr().expect("address");
    tokio::spawn(async move { forwarder.serve(local).await });

    // The proxy knows the guest: its policy, not its identity check, refuses.
    assert_eq!(
        connect_through(forwarding, "mirror.example.com").await,
        "HTTP/1.1 403 Forbidden"
    );
    let decisions: Vec<EgressDecision> = audit
        .events()
        .iter()
        .map(EgressAuditEvent::decision)
        .collect();
    assert_eq!(decisions, vec![EgressDecision::DeniedByPolicy]);

    // Once released, the same identity reaches nothing.
    client
        .release_sandbox(&key("first"), "sbx-1")
        .await
        .expect("release");
    assert_eq!(
        connect_through(forwarding, "mirror.example.com").await,
        "HTTP/1.1 403 Forbidden"
    );
    let last = audit.events().last().map(EgressAuditEvent::decision);
    assert_eq!(last, Some(EgressDecision::UnknownIdentity));
}
