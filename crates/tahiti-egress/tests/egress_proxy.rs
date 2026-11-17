mod support;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use support::{
    FailingAudit, Fixture, Https, LEASE_MS, NOW_MS, PUBLIC_V4, PUBLIC_V6, ip, owner,
    resolving_policy,
};
use tahiti_egress::{
    Destination, EgressClient, EgressClientErrorCode, EgressDecision, EgressTunnel,
};
use tahiti_guest_channel::{EgressGrant, EgressIdentity, GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{LeaseRequest, LeaseTarget};

const MIRROR: &str = "mirror.example.com:443";

/// Proves a tunnel reaches the destination: an HTTPS request inside it
/// succeeds against the destination's minted certificate.
async fn assert_reaches(fixture: &Fixture, identity: &EgressIdentity, tunnel: EgressTunnel) {
    let mut session = Https::open(tunnel, identity, "mirror.example.com", &fixture.clock).await;
    assert_eq!(session.get("/ok").await.expect("request").body, "ok");
}

#[tokio::test]
async fn valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let tunnel = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect("tunnel");
    assert_reaches(&fixture, &identity, tunnel).await;
    assert_eq!(fixture.connector.dialed().len(), 1);

    assert_eq!(fixture.decisions(), [EgressDecision::Allowed]);
    let events = fixture.audit.events();
    let event = &events[0];
    assert_eq!(event.decision(), EgressDecision::Allowed);
    let subject = event.subject().expect("authenticated subject");
    assert_eq!(
        (
            subject.tenant(),
            subject.workspace(),
            subject.run(),
            subject.sandbox_id(),
            subject.lease_id()
        ),
        ("tenant-a", "workspace-a", "run-a", "sandbox-1", "lease-1")
    );
    assert_eq!(event.destination(), Some(MIRROR));
    assert_eq!(event.at_unix_ms(), NOW_MS);
}

#[tokio::test]
async fn default_policy_denies_after_binding_identity() {
    let fixture = Fixture::build(Arc::new(tahiti_egress::DenyAll), None).await;
    let identity = fixture.scoped_guest();
    let error = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("deny-all policy");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);
    fixture.assert_nothing_dialed();
    assert_eq!(fixture.decisions(), [EgressDecision::DeniedByPolicy]);
    assert_eq!(
        fixture.audit.events()[0]
            .subject()
            .expect("subject")
            .tenant(),
        "tenant-a"
    );
}

#[tokio::test]
async fn forged_identity_headers_are_ignored() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let request = format!(
        "CONNECT {MIRROR} HTTP/1.1\r\nHost: {MIRROR}\r\n\
         Proxy-Authorization: Basic dGVuYW50LWI6c2VjcmV0\r\n\
         X-Tahiti-Tenant: tenant-b\r\nX-Tahiti-Workspace: workspace-b\r\n\
         X-Tahiti-Lease: lease-9\r\nX-Forwarded-For: 10.0.0.9\r\n\r\n"
    );
    let tunnel = fixture
        .client(&identity)
        .send_request(fixture.address, request.as_bytes())
        .await
        .expect("tunnel");
    assert_reaches(&fixture, &identity, tunnel).await;
    let subject = fixture.audit.events()[0]
        .subject()
        .cloned()
        .expect("subject");
    assert_eq!(
        (subject.tenant(), subject.workspace(), subject.lease_id()),
        ("tenant-a", "workspace-a", "lease-1"),
        "identity comes from the certificate and grant, never from headers"
    );
}

#[tokio::test]
async fn missing_unscoped_and_foreign_identities_are_rejected() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let authority = fixture
        .issuer
        .issue_proxy_identity()
        .expect("proxy")
        .authority()
        .clone();

    // No client certificate at all.
    let anonymous = EgressClient::from_parts(None, &authority, fixture.clock.clone())
        .expect("anonymous client");
    let error = anonymous
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("missing identity");
    assert_eq!(error.code(), EgressClientErrorCode::Unauthenticated);

    // An unscoped guest: credentials issued without egress carry none, and
    // the channel's own client certificate is not an egress identity.
    let (_bundle, credential) = fixture
        .issuer
        .issue(&fixture.manager, &fixture.owner, &target)
        .expect("issue")
        .into_parts();
    let unscoped = EgressClient::from_parts(
        Some(credential.client_identity()),
        &authority,
        fixture.clock.clone(),
    )
    .expect("client");
    let error = unscoped
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("unscoped");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    // A certificate from a foreign authority.
    let foreign = GuestCredentialIssuer::new(fixture.clock.clone())
        .expect("issuer")
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &target,
            IssueOptions { egress: true },
        )
        .expect("issue")
        .into_parts()
        .0
        .egress_identity()
        .expect("identity");
    let foreign_client = EgressClient::from_parts(
        Some((
            foreign.certificate().clone(),
            foreign.private_key().clone_key(),
        )),
        &authority,
        fixture.clock.clone(),
    )
    .expect("client");
    let error = foreign_client
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("foreign authority");
    assert_eq!(error.code(), EgressClientErrorCode::Unauthenticated);

    // A valid certificate whose grant was never registered (forged scope).
    let unregistered = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &target,
            IssueOptions { egress: true },
        )
        .expect("issue")
        .into_parts()
        .0
        .egress_identity()
        .expect("identity");
    let error = fixture
        .client(&unregistered)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("unregistered");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    fixture.assert_nothing_dialed();
    assert_eq!(
        fixture.decisions(),
        [
            EgressDecision::UnknownIdentity,
            EgressDecision::UnknownIdentity
        ]
    );
    assert!(
        fixture
            .audit
            .events()
            .iter()
            .all(|event| event.subject().is_none())
    );
}

#[tokio::test]
async fn cross_workspace_and_stale_leases_are_rejected() {
    let fixture = Fixture::new().await;
    let target_a = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity_a = fixture.guest(&fixture.owner, &target_a);

    // Workspace B's grant does not make workspace A's certificate valid, and
    // B's certificate does not match A's grant.
    let owner_b = owner("workspace-b");
    let target_b = fixture.lease(&owner_b, "lease-2", "sandbox-2");
    let identity_b = fixture.guest(&owner_b, &target_b);
    assert_ne!(identity_a.name(), identity_b.name());
    fixture.proxy.revoke(identity_a.name());
    let error = fixture
        .client(&identity_a)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("revoked grant");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);
    let tunnel = fixture
        .client(&identity_b)
        .connect(fixture.address, MIRROR)
        .await
        .expect("workspace b still works");
    assert_reaches(&fixture, &identity_b, tunnel).await;

    // A released lease makes its still-unexpired certificate stale.
    fixture
        .manager
        .release(&owner_b, &target_b)
        .expect("release");
    let error = fixture
        .client(&identity_b)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("stale lease");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    assert_eq!(fixture.connector.dialed().len(), 1);
    assert_eq!(
        fixture.decisions(),
        [
            EgressDecision::UnknownIdentity,
            EgressDecision::Allowed,
            EgressDecision::InactiveLease
        ]
    );
    assert_eq!(
        fixture.audit.events()[2]
            .subject()
            .expect("subject")
            .workspace(),
        "workspace-b"
    );
}

#[tokio::test]
async fn identity_expiry_and_rotation_are_enforced() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let old = fixture.guest(&fixture.owner, &target);
    fixture
        .client(&old)
        .connect(fixture.address, MIRROR)
        .await
        .expect("fresh identity");

    // Before the lease ends, renew it and rotate both the proxy and guest
    // credentials. The old certificate expires with the original lease.
    fixture.clock.set(NOW_MS + 500_000);
    fixture
        .manager
        .renew(&fixture.owner, &target, LEASE_MS)
        .expect("renew");
    fixture
        .proxy
        .rotate(&fixture.issuer.issue_proxy_identity().expect("proxy"))
        .expect("rotate proxy");
    let rotated = fixture.guest(&fixture.owner, &target);
    let tunnel = fixture
        .client(&rotated)
        .connect(fixture.address, MIRROR)
        .await
        .expect("rotated identity");
    assert_reaches(&fixture, &rotated, tunnel).await;

    // Past the old certificate's expiry only the rotated one works.
    fixture.clock.set(NOW_MS + 650_000);
    let error = fixture
        .client(&old)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("expired certificate");
    assert_eq!(error.code(), EgressClientErrorCode::Unauthenticated);
    fixture
        .client(&rotated)
        .connect(fixture.address, MIRROR)
        .await
        .expect("rotated identity still valid");

    // Past the rotated certificate's expiry nothing works.
    fixture.clock.set(NOW_MS + 1_250_000);
    let error = fixture
        .client(&rotated)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("expired");
    assert!(matches!(
        error.code(),
        EgressClientErrorCode::Unauthenticated | EgressClientErrorCode::Denied
    ));
}

#[tokio::test]
async fn an_open_tunnel_closes_when_the_lease_ends() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    assert_eq!(session.get("/ok").await.expect("get").body, "ok");

    fixture
        .manager
        .release(&fixture.owner, &target)
        .expect("release");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = tokio::time::timeout(Duration::from_secs(2), session.get("/ok"))
        .await
        .expect("the closed tunnel answers promptly");
    assert!(after.is_err(), "no request completes after the lease ends");
}

#[tokio::test]
async fn malformed_requests_are_bounded_and_never_connect() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let oversized = format!(
        "CONNECT {MIRROR} HTTP/1.1\r\nX-Padding: {}\r\n\r\n",
        "a".repeat(9_000)
    );
    let many_headers = format!("CONNECT {MIRROR} HTTP/1.1\r\n{}\r\n", "X: y\r\n".repeat(65));
    for request in [
        format!("GET https://{MIRROR}/ HTTP/1.1\r\nHost: {MIRROR}\r\n\r\n"),
        "CONNECT example.com HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT example.com:0 HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT exa mple.com:443 HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT [::1:443 HTTP/1.1\r\n\r\n".to_owned(),
        format!("CONNECT {MIRROR} HTTP/1.0\r\n\r\n"),
        format!("CONNECT {MIRROR} HTTP/1.1\n\n"),
        oversized,
        many_headers,
    ] {
        let error = fixture
            .client(&identity)
            .send_request(fixture.address, request.as_bytes())
            .await
            .expect_err("malformed request");
        assert!(
            matches!(
                error.code(),
                EgressClientErrorCode::Rejected | EgressClientErrorCode::Unavailable
            ),
            "{request:.40}: {:?}",
            error.code()
        );
    }
    fixture.assert_nothing_dialed();
    assert!(
        fixture
            .decisions()
            .iter()
            .all(|decision| *decision == EgressDecision::MalformedRequest)
    );
}

#[tokio::test]
async fn audit_failure_fails_closed() {
    let fixture = Fixture::build(Arc::new(resolving_policy()), Some(Arc::new(FailingAudit))).await;
    let identity = fixture.scoped_guest();
    let error = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("unaudited egress");
    assert!(matches!(
        error.code(),
        EgressClientErrorCode::Unavailable | EgressClientErrorCode::Denied
    ));
    fixture.assert_nothing_dialed();
}

#[tokio::test]
async fn grants_must_match_their_lease_binding_and_be_unexpired() {
    let fixture = Fixture::new().await;
    // A lease longer than the 15-minute credential cap, so the grant expires
    // while its lease is still live.
    fixture
        .manager
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 3_600_000).expect("request"),
        )
        .expect("acquire");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");
    let grant: EgressGrant = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &target,
            IssueOptions { egress: true },
        )
        .expect("issue")
        .egress_grant()
        .expect("grant")
        .clone();
    fixture.clock.set(NOW_MS + 901_000);
    assert!(
        fixture
            .manager
            .active_lease(&fixture.owner, &target)
            .is_ok(),
        "the lease outlives the grant"
    );
    assert!(
        fixture.proxy.register(grant).is_err(),
        "expired grants are refused"
    );
}

#[test]
fn destinations_render_ipv6_with_brackets() {
    let destination = Destination::parse("[2001:db8::1]:443").expect("destination");
    assert_eq!(destination.to_string(), "[2001:db8::1]:443");
    assert!(Destination::parse("example.com:443").is_ok());
    for invalid in [
        "example.com",
        "example.com:0",
        "example.com:70000",
        ":443",
        "a..b:1",
    ] {
        assert!(Destination::parse(invalid).is_err(), "{invalid}");
    }
}

#[tokio::test]
async fn allowed_public_hostnames_tunnel_to_exactly_the_pinned_address() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    for (host, pinned) in [
        ("mirror.example.com", format!("{PUBLIC_V4}:443")),
        ("v6.example.com", format!("[{PUBLIC_V6}]:443")),
    ] {
        let mut session = fixture.https(&identity, host).await;
        assert_eq!(session.get("/ok").await.expect("get").body, "ok");
        let pinned: SocketAddr = pinned.parse().expect("addr");
        assert_eq!(fixture.connector.dialed().last(), Some(&pinned));
        let event = fixture
            .audit
            .events()
            .into_iter()
            .rfind(|event| event.decision() == EgressDecision::Allowed)
            .expect("event");
        assert_eq!(event.destination(), Some(format!("{host}:443").as_str()));
        assert_eq!(event.pinned(), Some(pinned));
        assert_eq!(event.resolved(), [pinned.ip()]);
    }
}

#[tokio::test]
async fn unsafe_and_literal_destinations_are_blocked_before_connecting() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    for destination in [
        "rebound.example.com:443",
        "93.184.215.14:443",
        "[::ffff:127.0.0.1]:443",
        "169.254.169.254:80",
        "unlisted.example.com:443",
    ] {
        let error = fixture
            .client(&identity)
            .connect(fixture.address, destination)
            .await
            .expect_err("blocked");
        assert_eq!(error.code(), EgressClientErrorCode::Denied, "{destination}");
    }
    for destination in ["2130706433:80", "0x7f000001:80", "127.1:80"] {
        let request = format!("CONNECT {destination} HTTP/1.1\r\n\r\n");
        let error = fixture
            .client(&identity)
            .send_request(fixture.address, request.as_bytes())
            .await
            .expect_err("numeric name");
        assert_eq!(
            error.code(),
            EgressClientErrorCode::Rejected,
            "{destination}"
        );
    }
    fixture.assert_nothing_dialed();
    assert_eq!(
        fixture.decisions(),
        [
            EgressDecision::DeniedUnsafeAddress,
            EgressDecision::DeniedIpLiteral,
            EgressDecision::DeniedIpLiteral,
            EgressDecision::DeniedIpLiteral,
            EgressDecision::DeniedByPolicy,
            EgressDecision::MalformedRequest,
            EgressDecision::MalformedRequest,
            EgressDecision::MalformedRequest,
        ]
    );
    assert_eq!(
        fixture.audit.events()[0].resolved(),
        [ip(PUBLIC_V4), ip("127.0.0.1")],
        "the rebinding answer is audited"
    );
}
