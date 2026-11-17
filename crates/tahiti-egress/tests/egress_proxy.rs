use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_egress::{
    AllowRule, ConnectFuture, DenyReason, Destination, DestinationHost, EgressAuditEvent,
    EgressAuditSink, EgressClient, EgressClientErrorCode, EgressDecision, EgressProxy,
    EgressSubject, MemoryEgressAuditSink, PolicyFuture, PolicyVerdict, ResolveFuture, Resolver,
    ResolvingPolicy, UpstreamConnector,
};
use tahiti_guest_channel::{EgressGrant, EgressIdentity, GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;

/// Allows only loopback IP destinations; everything else is denied.
struct AllowLoopback;

impl tahiti_egress::DestinationPolicy for AllowLoopback {
    fn decide<'a>(
        &'a self,
        _subject: &'a EgressSubject,
        destination: &'a Destination,
    ) -> PolicyFuture<'a> {
        let verdict = match destination.host() {
            DestinationHost::Ip(ip) if ip.is_loopback() => {
                PolicyVerdict::allow(SocketAddr::new(*ip, destination.port()), Vec::new())
            }
            _ => PolicyVerdict::deny(DenyReason::NotAllowed, Vec::new()),
        };
        Box::pin(async move { verdict })
    }
}

/// Resolves names from a fixed table.
struct TableResolver(Vec<(&'static str, Vec<IpAddr>)>);

impl Resolver for TableResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        let answer = self
            .0
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, addresses)| addresses.clone())
            .ok_or(tahiti_egress::ResolveError);
        Box::pin(async move { answer })
    }
}

/// Records the pinned address the proxy dials, then reaches a local server
/// in its place, since tests cannot connect to real public addresses.
struct RecordingConnector {
    local: SocketAddr,
    dialed: Mutex<Vec<SocketAddr>>,
}

impl UpstreamConnector for RecordingConnector {
    fn connect(&self, address: SocketAddr) -> ConnectFuture<'_> {
        self.dialed.lock().expect("lock").push(address);
        Box::pin(tokio::net::TcpStream::connect(self.local))
    }
}

struct FailingAudit;

impl EgressAuditSink for FailingAudit {
    fn record(&self, _event: &EgressAuditEvent) -> Result<(), tahiti_egress::EgressAuditError> {
        Err(tahiti_egress::EgressAuditError)
    }
}

struct Fixture {
    clock: FakeClock,
    manager: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    issuer: GuestCredentialIssuer<FakeClock>,
    owner: AuthorizationContext,
    audit: Arc<MemoryEgressAuditSink>,
    proxy: EgressProxy,
    address: SocketAddr,
}

impl Fixture {
    async fn new(policy: Arc<dyn tahiti_egress::DestinationPolicy>) -> Self {
        Self::with_audit(policy, None).await
    }

    async fn with_audit(
        policy: Arc<dyn tahiti_egress::DestinationPolicy>,
        audit_override: Option<Arc<dyn EgressAuditSink>>,
    ) -> Self {
        Self::build(policy, audit_override, None).await
    }

    async fn build(
        policy: Arc<dyn tahiti_egress::DestinationPolicy>,
        audit_override: Option<Arc<dyn EgressAuditSink>>,
        upstream: Option<Arc<dyn UpstreamConnector>>,
    ) -> Self {
        let clock = FakeClock::new(NOW_MS);
        let manager =
            Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager"));
        let issuer = GuestCredentialIssuer::new(clock.clone()).expect("issuer");
        let owner = owner("workspace-a");
        let audit = Arc::new(MemoryEgressAuditSink::new());
        let sink: Arc<dyn EgressAuditSink> = audit_override.unwrap_or_else(|| audit.clone());
        let identity = issuer.issue_proxy_identity().expect("proxy identity");
        let proxy = match upstream {
            Some(upstream) => EgressProxy::with_upstream(
                &identity,
                manager.clone(),
                policy,
                sink,
                upstream,
                clock.clone(),
            ),
            None => EgressProxy::new(&identity, manager.clone(), policy, sink, clock.clone()),
        }
        .expect("proxy");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let serving = proxy.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        Self {
            clock,
            manager,
            issuer,
            owner,
            audit,
            proxy,
            address,
        }
    }

    fn lease(&self, owner: &AuthorizationContext, lease: &str, sandbox: &str) -> LeaseTarget {
        self.manager
            .acquire(
                owner,
                &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("request"),
            )
            .expect("acquire");
        LeaseTarget::new(lease, sandbox).expect("target")
    }

    /// Issues egress credentials and registers the grant, as the manager does.
    fn guest(&self, owner: &AuthorizationContext, target: &LeaseTarget) -> EgressIdentity {
        let issued = self
            .issuer
            .issue_with(&self.manager, owner, target, IssueOptions { egress: true })
            .expect("issue");
        self.proxy
            .register(issued.egress_grant().expect("grant").clone())
            .expect("register");
        let (bundle, _credential) = issued.into_parts();
        bundle.egress_identity().expect("identity")
    }

    fn client(&self, identity: &EgressIdentity) -> EgressClient {
        EgressClient::new(identity, self.clock.clone()).expect("client")
    }
}

fn owner(workspace: &str) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        "tenant-a",
        workspace,
        "run-a",
    )
    .expect("binding")
    .bind_verified_credential(u64::MAX)
    .expect("authorization")
}

/// A loopback echo server that counts accepted connections.
async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 1_024];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (address, accepted)
}

async fn assert_echo(tunnel: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin)) {
    tunnel.write_all(b"through the proxy").await.expect("write");
    let mut buffer = [0_u8; 17];
    tunnel.read_exact(&mut buffer).await.expect("read echo");
    assert_eq!(&buffer, b"through the proxy");
}

fn decisions(audit: &MemoryEgressAuditSink) -> Vec<EgressDecision> {
    audit
        .events()
        .iter()
        .map(EgressAuditEvent::decision)
        .collect()
}

#[tokio::test]
async fn valid_scoped_guest_reaches_an_allowed_destination_and_is_recorded() {
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let (echo, accepted) = echo_server().await;

    let mut tunnel = fixture
        .client(&identity)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect("tunnel");
    assert_echo(&mut tunnel).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let events = fixture.audit.events();
    assert_eq!(events.len(), 1);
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
    assert_eq!(event.destination(), Some(echo.to_string().as_str()));
    assert_eq!(event.at_unix_ms(), NOW_MS);
}

#[tokio::test]
async fn default_policy_denies_after_binding_identity() {
    let fixture = Fixture::new(Arc::new(tahiti_egress::DenyAll)).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let (echo, accepted) = echo_server().await;

    let error = fixture
        .client(&identity)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("deny-all policy");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "no direct or proxied path"
    );
    assert_eq!(decisions(&fixture.audit), [EgressDecision::DeniedByPolicy]);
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
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let (echo, _accepted) = echo_server().await;

    let request = format!(
        "CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\
         Proxy-Authorization: Basic dGVuYW50LWI6c2VjcmV0\r\n\
         X-Tahiti-Tenant: tenant-b\r\nX-Tahiti-Workspace: workspace-b\r\n\
         X-Tahiti-Lease: lease-9\r\nX-Forwarded-For: 10.0.0.9\r\n\r\n"
    );
    let mut tunnel = fixture
        .client(&identity)
        .send_request(fixture.address, request.as_bytes())
        .await
        .expect("tunnel");
    assert_echo(&mut tunnel).await;
    let event = &fixture.audit.events()[0];
    let subject = event.subject().expect("subject");
    assert_eq!(
        (subject.tenant(), subject.workspace(), subject.lease_id()),
        ("tenant-a", "workspace-a", "lease-1"),
        "identity comes from the certificate and grant, never from headers"
    );
}

#[tokio::test]
async fn missing_unscoped_and_foreign_identities_are_rejected() {
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (echo, accepted) = echo_server().await;

    // No client certificate at all.
    let authority = fixture
        .issuer
        .issue_proxy_identity()
        .expect("proxy")
        .authority()
        .clone();
    let anonymous = EgressClient::from_parts(None, &authority, fixture.clock.clone())
        .expect("anonymous client");
    let error = anonymous
        .connect(fixture.address, &echo.to_string())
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
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("unscoped");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    // A certificate from a foreign authority.
    let foreign_issuer = GuestCredentialIssuer::new(fixture.clock.clone()).expect("issuer");
    let foreign = foreign_issuer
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
        .connect(fixture.address, &echo.to_string())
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
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("unregistered");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert_eq!(
        decisions(&fixture.audit),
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
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let (echo, accepted) = echo_server().await;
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
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("revoked grant");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);
    fixture
        .client(&identity_b)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect("workspace b still works");

    // A released lease makes its still-unexpired certificate stale.
    fixture
        .manager
        .release(&owner_b, &target_b)
        .expect("release");
    let error = fixture
        .client(&identity_b)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("stale lease");
    assert_eq!(error.code(), EgressClientErrorCode::Denied);

    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(
        decisions(&fixture.audit),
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
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let (echo, _accepted) = echo_server().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let old = fixture.guest(&fixture.owner, &target);
    fixture
        .client(&old)
        .connect(fixture.address, &echo.to_string())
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
    fixture
        .client(&rotated)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect("rotated identity");

    // Past the old certificate's expiry only the rotated one works.
    fixture.clock.set(NOW_MS + 650_000);
    let error = fixture
        .client(&old)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("expired certificate");
    assert_eq!(error.code(), EgressClientErrorCode::Unauthenticated);
    fixture
        .client(&rotated)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect("rotated identity still valid");

    // Past the rotated certificate's expiry nothing works.
    fixture.clock.set(NOW_MS + 1_250_000);
    let error = fixture
        .client(&rotated)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("expired");
    assert!(matches!(
        error.code(),
        EgressClientErrorCode::Unauthenticated | EgressClientErrorCode::Denied
    ));
}

#[tokio::test]
async fn an_open_tunnel_closes_when_the_lease_ends() {
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let (echo, _accepted) = echo_server().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let mut tunnel = fixture
        .client(&identity)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect("tunnel");
    assert_echo(&mut tunnel).await;

    fixture
        .manager
        .release(&fixture.owner, &target)
        .expect("release");
    let mut buffer = [0_u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut buffer))
        .await
        .expect("tunnel must close promptly");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
}

#[tokio::test]
async fn malformed_requests_are_bounded_and_never_connect() {
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let (echo, accepted) = echo_server().await;
    let oversized = format!(
        "CONNECT {echo} HTTP/1.1\r\nX-Padding: {}\r\n\r\n",
        "a".repeat(9_000)
    );
    let many_headers = format!("CONNECT {echo} HTTP/1.1\r\n{}\r\n", "X: y\r\n".repeat(65));
    for request in [
        format!("GET http://{echo}/ HTTP/1.1\r\nHost: {echo}\r\n\r\n"),
        "CONNECT example.com HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT example.com:0 HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT exa mple.com:443 HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT [::1:443 HTTP/1.1\r\n\r\n".to_owned(),
        format!("CONNECT {echo} HTTP/1.0\r\n\r\n"),
        format!("CONNECT {echo} HTTP/1.1\n\n"),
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
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert!(
        decisions(&fixture.audit)
            .iter()
            .all(|decision| *decision == EgressDecision::MalformedRequest)
    );
}

#[tokio::test]
async fn audit_failure_fails_closed() {
    let fixture = Fixture::with_audit(Arc::new(AllowLoopback), Some(Arc::new(FailingAudit))).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);
    let (echo, accepted) = echo_server().await;
    let error = fixture
        .client(&identity)
        .connect(fixture.address, &echo.to_string())
        .await
        .expect_err("unaudited egress");
    assert!(matches!(
        error.code(),
        EgressClientErrorCode::Unavailable | EgressClientErrorCode::Denied
    ));
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn grants_must_match_their_lease_binding_and_be_unexpired() {
    let fixture = Fixture::new(Arc::new(AllowLoopback)).await;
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

const PUBLIC_V4: &str = "93.184.215.14";
const PUBLIC_V6: &str = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";

async fn resolving_fixture(local: SocketAddr) -> (Fixture, Arc<RecordingConnector>) {
    let resolver = TableResolver(vec![
        ("mirror.example.com", vec![PUBLIC_V4.parse().expect("ip")]),
        ("v6.example.com", vec![PUBLIC_V6.parse().expect("ip")]),
        (
            "rebound.example.com",
            vec![
                PUBLIC_V4.parse().expect("ip"),
                "127.0.0.1".parse().expect("ip"),
            ],
        ),
    ]);
    let policy = ResolvingPolicy::new(
        vec![
            AllowRule::new("mirror.example.com", &[443]).expect("rule"),
            AllowRule::new("v6.example.com", &[443]).expect("rule"),
            AllowRule::new("rebound.example.com", &[443]).expect("rule"),
        ],
        Arc::new(resolver),
    )
    .expect("policy");
    let connector = Arc::new(RecordingConnector {
        local,
        dialed: Mutex::new(Vec::new()),
    });
    let fixture = Fixture::build(Arc::new(policy), None, Some(connector.clone())).await;
    (fixture, connector)
}

#[tokio::test]
async fn allowed_public_hostnames_tunnel_to_exactly_the_pinned_address() {
    let (echo, _accepted) = echo_server().await;
    let (fixture, connector) = resolving_fixture(echo).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);

    for (name, pinned) in [
        ("mirror.example.com:443", format!("{PUBLIC_V4}:443")),
        ("v6.example.com:443", format!("[{PUBLIC_V6}]:443")),
    ] {
        let mut tunnel = fixture
            .client(&identity)
            .connect(fixture.address, name)
            .await
            .expect("tunnel");
        assert_echo(&mut tunnel).await;
        let pinned: SocketAddr = pinned.parse().expect("addr");
        assert_eq!(connector.dialed.lock().expect("lock").last(), Some(&pinned));
        let event = fixture.audit.events().last().cloned().expect("event");
        assert_eq!(event.decision(), EgressDecision::Allowed);
        assert_eq!(event.destination(), Some(name));
        assert_eq!(event.pinned(), Some(pinned));
        assert_eq!(event.resolved(), [pinned.ip()]);
    }
}

#[tokio::test]
async fn unsafe_and_literal_destinations_are_blocked_before_connecting() {
    let (echo, _accepted) = echo_server().await;
    let (fixture, connector) = resolving_fixture(echo).await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let identity = fixture.guest(&fixture.owner, &target);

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
    assert!(
        connector.dialed.lock().expect("lock").is_empty(),
        "nothing was dialed"
    );
    assert_eq!(
        decisions(&fixture.audit),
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
        [
            PUBLIC_V4.parse::<IpAddr>().expect("ip"),
            "127.0.0.1".parse::<IpAddr>().expect("ip")
        ],
        "the rebinding answer is audited"
    );
}
