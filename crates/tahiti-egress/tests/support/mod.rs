//! Shared egress proxy fixture: a lease-bound guest, the proxy, a table
//! resolver, and a local HTTPS upstream that stands in for public servers.
#![allow(dead_code)]

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_egress::{
    AllowRule, ConnectFuture, DestinationPolicy, EgressAuditEvent, EgressAuditSink, EgressClient,
    EgressDecision, EgressProxy, EgressQuotas, EgressTunnel, MemoryEgressAuditSink, ProxyOptions,
    ResolveFuture, Resolver, ResolvingPolicy, UpstreamConnector,
};
use tahiti_guest_channel::{
    ClockTimeProvider, EgressIdentity, GuestCredentialIssuer, IssueOptions,
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

pub const NOW_MS: u64 = 1_800_000_000_000;
pub const LEASE_MS: u64 = 600_000;
pub const PUBLIC_V4: &str = "93.184.215.14";
pub const PUBLIC_V6: &str = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";
pub const SECOND_V4: &str = "93.184.215.20";

/// Names the upstream's certificate covers.
const UPSTREAM_NAMES: &[&str] = &[
    "mirror.example.com",
    "v6.example.com",
    "mirror2.example.com",
    "rebound.example.com",
];

/// Where each `/redirect/<case>` points.
pub const REDIRECTS: &[(&str, &str)] = &[
    ("public", "https://mirror2.example.com/ok"),
    ("relative", "/ok"),
    ("network-path", "//mirror2.example.com/ok"),
    ("private", "https://internal.example.com/ok"),
    ("downgrade", "http://mirror2.example.com/ok"),
    ("credentials", "https://user:secret@mirror2.example.com/ok"),
    ("ftp", "ftp://mirror2.example.com/ok"),
    ("javascript", "javascript:alert(1)"),
    ("literal", "https://169.254.169.254/latest/meta-data"),
    ("mapped", "https://[::ffff:10.0.0.1]/"),
    ("decimal", "https://2130706433/"),
    ("unlisted", "https://evil.example.net/"),
    ("backslash", "https:\\\\evil.example.net/"),
    ("wrong-port", "https://mirror2.example.com:8443/ok"),
    ("unresolvable", "https://gone.example.com/ok"),
];

pub fn ip(value: &str) -> IpAddr {
    value.parse().expect("ip")
}

/// Resolves names from a fixed table.
pub struct TableResolver(pub Vec<(&'static str, Vec<IpAddr>)>);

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

/// Records each pinned address the proxy dials, then reaches the local
/// upstream in its place, since tests cannot reach real public addresses.
pub struct RecordingConnector {
    pub local: SocketAddr,
    pub dialed: Mutex<Vec<SocketAddr>>,
}

impl RecordingConnector {
    pub fn dialed(&self) -> Vec<SocketAddr> {
        self.dialed.lock().expect("lock").clone()
    }
}

impl UpstreamConnector for RecordingConnector {
    fn connect(&self, address: SocketAddr) -> ConnectFuture<'_> {
        self.dialed.lock().expect("lock").push(address);
        Box::pin(TcpStream::connect(self.local))
    }
}

pub struct FailingAudit;

impl EgressAuditSink for FailingAudit {
    fn record(&self, _event: &EgressAuditEvent) -> Result<(), tahiti_egress::EgressAuditError> {
        Err(tahiti_egress::EgressAuditError)
    }
}

/// A local HTTPS server whose certificate covers the allowlisted test names.
pub struct Upstream {
    pub address: SocketAddr,
    pub root: CertificateDer<'static>,
    /// The headers of the most recent request, lowercased name and value.
    pub last_headers: Arc<Mutex<Vec<(String, String)>>>,
    /// The TLS key-exchange group negotiated by the most recent upstream connection.
    pub last_kx_group: Arc<Mutex<Option<rustls::NamedGroup>>>,
}

impl Upstream {
    pub async fn start() -> Self {
        let authority_key = tahiti_tls::generate_key_pair().expect("key");
        let mut authority = rcgen::CertificateParams::default();
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let authority_certificate = authority.self_signed(&authority_key).expect("ca");
        let issuer = rcgen::Issuer::new(authority, authority_key);
        let leaf_key = tahiti_tls::generate_key_pair().expect("key");
        let leaf = rcgen::CertificateParams::new(
            UPSTREAM_NAMES
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .expect("params")
        .signed_by(&leaf_key, &issuer)
        .expect("leaf");
        let mut config = tahiti_tls::server_config_builder()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let last_headers = Arc::new(Mutex::new(Vec::new()));
        let last_kx_group = Arc::new(Mutex::new(None));
        let headers = last_headers.clone();
        let kx_group = last_kx_group.clone();
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let headers = headers.clone();
                let kx_group = kx_group.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    *kx_group.lock().expect("lock") = tls
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(rustls::crypto::SupportedKxGroup::name);
                    let service = service_fn(move |request: Request<Incoming>| {
                        let headers = headers.clone();
                        async move { Ok::<_, Infallible>(route(request, &headers).await) }
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self {
            address,
            root: authority_certificate.der().clone(),
            last_headers,
            last_kx_group,
        }
    }
}

/// Routes: `/ok`, `/host` (echoes Host), `/private` (private content),
/// `/bytes/<n>` (n bytes), `/upload` (echoes the body length), and the
/// `/redirect/<case>` table.
async fn route(
    request: Request<Incoming>,
    headers: &Mutex<Vec<(String, String)>>,
) -> Response<Full<Bytes>> {
    *headers.lock().expect("lock") = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let path = request.uri().path().to_owned();
    if let Some(count) = path.strip_prefix("/bytes/") {
        let count: usize = count.parse().expect("byte count");
        return Response::new(Full::new(Bytes::from(vec![b'x'; count])));
    }
    if path == "/upload" {
        let received = match request.into_body().collect().await {
            Ok(body) => body.to_bytes().len(),
            Err(_error) => 0,
        };
        return Response::new(Full::new(Bytes::from(received.to_string())));
    }
    if let Some(case) = path.strip_prefix("/redirect/") {
        let location = REDIRECTS
            .iter()
            .find(|(name, _)| *name == case)
            .map(|(_, location)| *location)
            .expect("redirect case");
        return Response::builder()
            .status(StatusCode::FOUND)
            .header("location", location)
            .body(Full::new(Bytes::new()))
            .expect("response");
    }
    let body = match path.as_str() {
        "/ok" => "ok".to_owned(),
        "/private" => "PRIVATE-CONTENT".to_owned(),
        "/host" => request
            .headers()
            .get("host")
            .and_then(|host| host.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        _ => "not found".to_owned(),
    };
    Response::new(Full::new(Bytes::from(body)))
}

pub fn owner(workspace: &str) -> AuthorizationContext {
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

/// The default test allowlist and resolver.
pub fn resolving_policy() -> ResolvingPolicy {
    let resolver = TableResolver(vec![
        ("mirror.example.com", vec![ip(PUBLIC_V4)]),
        ("v6.example.com", vec![ip(PUBLIC_V6)]),
        ("mirror2.example.com", vec![ip(SECOND_V4)]),
        ("rebound.example.com", vec![ip(PUBLIC_V4), ip("127.0.0.1")]),
        ("internal.example.com", vec![ip("10.0.0.5")]),
        ("unverified.example.com", vec![ip(SECOND_V4)]),
    ]);
    ResolvingPolicy::new(
        [
            "mirror.example.com",
            "v6.example.com",
            "mirror2.example.com",
            "rebound.example.com",
            "internal.example.com",
            "unverified.example.com",
            "gone.example.com",
        ]
        .iter()
        .map(|name| AllowRule::new(name, &[443]).expect("rule"))
        .collect(),
        Arc::new(resolver),
    )
    .expect("policy")
}

pub struct Fixture {
    pub clock: FakeClock,
    pub manager: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    pub issuer: GuestCredentialIssuer<FakeClock>,
    pub owner: AuthorizationContext,
    pub audit: Arc<MemoryEgressAuditSink>,
    pub proxy: EgressProxy,
    pub address: SocketAddr,
    pub connector: Arc<RecordingConnector>,
    pub upstream: Upstream,
}

impl Fixture {
    pub async fn new() -> Self {
        Self::build(Arc::new(resolving_policy()), None).await
    }

    pub async fn build(
        policy: Arc<dyn DestinationPolicy>,
        audit_override: Option<Arc<dyn EgressAuditSink>>,
    ) -> Self {
        Self::build_with(policy, audit_override, None).await
    }

    /// The default policy with explicit egress quotas.
    pub async fn with_quotas(quotas: EgressQuotas) -> Self {
        Self::build_with(Arc::new(resolving_policy()), None, Some(quotas)).await
    }

    pub async fn build_with(
        policy: Arc<dyn DestinationPolicy>,
        audit_override: Option<Arc<dyn EgressAuditSink>>,
        quotas: Option<EgressQuotas>,
    ) -> Self {
        let clock = FakeClock::new(NOW_MS);
        let manager =
            Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager"));
        let issuer = GuestCredentialIssuer::new(clock.clone()).expect("issuer");
        let audit = Arc::new(MemoryEgressAuditSink::new());
        let sink: Arc<dyn EgressAuditSink> = audit_override.unwrap_or_else(|| audit.clone());
        let upstream = Upstream::start().await;
        let connector = Arc::new(RecordingConnector {
            local: upstream.address,
            dialed: Mutex::new(Vec::new()),
        });
        let mut roots = RootCertStore::empty();
        roots.add(upstream.root.clone()).expect("root");
        let proxy = EgressProxy::with_options(
            &issuer.issue_proxy_identity().expect("proxy identity"),
            manager.clone(),
            policy,
            sink,
            match quotas {
                Some(quotas) => ProxyOptions::new(connector.clone(), roots).with_quotas(quotas),
                None => ProxyOptions::new(connector.clone(), roots),
            },
            clock.clone(),
        )
        .expect("proxy");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let serving = proxy.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        Self {
            clock,
            manager,
            issuer,
            owner: owner("workspace-a"),
            audit,
            proxy,
            address,
            connector,
            upstream,
        }
    }

    pub fn lease(&self, owner: &AuthorizationContext, lease: &str, sandbox: &str) -> LeaseTarget {
        self.manager
            .acquire(
                owner,
                &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("request"),
            )
            .expect("acquire");
        LeaseTarget::new(lease, sandbox).expect("target")
    }

    /// Issues egress credentials and registers the grant, as the manager does.
    pub fn guest(&self, owner: &AuthorizationContext, target: &LeaseTarget) -> EgressIdentity {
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

    /// A registered guest on a fresh lease.
    pub fn scoped_guest(&self) -> EgressIdentity {
        let target = self.lease(&self.owner, "lease-1", "sandbox-1");
        self.guest(&self.owner, &target)
    }

    pub fn client(&self, identity: &EgressIdentity) -> EgressClient {
        EgressClient::new(identity, self.clock.clone()).expect("client")
    }

    /// Opens a CONNECT tunnel and an HTTPS session inside it, as a guest tool
    /// trusting the interception authority would.
    pub async fn https(&self, identity: &EgressIdentity, host: &str) -> Https {
        let tunnel = self
            .client(identity)
            .connect(self.address, &format!("{host}:443"))
            .await
            .expect("tunnel");
        Https::open(tunnel, identity, host, &self.clock).await
    }

    /// The proxy dialed no upstream address at all.
    pub fn assert_nothing_dialed(&self) {
        assert_eq!(
            self.connector.dialed(),
            Vec::<SocketAddr>::new(),
            "nothing was dialed"
        );
    }

    /// No request reached the upstream server.
    pub fn assert_upstream_untouched(&self) {
        assert_eq!(
            *self.upstream.last_headers.lock().expect("lock"),
            Vec::<(String, String)>::new(),
            "no request reached the upstream"
        );
    }

    /// Tunnel-level decisions, without the per-request start and completion
    /// records.
    pub fn decisions(&self) -> Vec<EgressDecision> {
        self.audit
            .events()
            .iter()
            .map(EgressAuditEvent::decision)
            .filter(|decision| {
                !matches!(
                    decision,
                    EgressDecision::UpstreamConnected
                        | EgressDecision::RequestStarted
                        | EgressDecision::RequestCompleted
                )
            })
            .collect()
    }
}

/// The guest's HTTPS client inside a tunnel.
pub struct Https {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    host: String,
}

pub struct Reply {
    pub status: StatusCode,
    pub location: Option<String>,
    pub body: String,
}

/// The guest-side TLS stream inside a tunnel.
pub type InnerTls = TlsStream<EgressTunnel>;

pub async fn inner_tls(
    tunnel: EgressTunnel,
    identity: &EgressIdentity,
    host: &str,
    clock: &FakeClock,
    alpn: &[&[u8]],
) -> std::io::Result<InnerTls> {
    let mut roots = RootCertStore::empty();
    roots
        .add(identity.interception_authority().clone())
        .expect("interception root");
    let mut config = tahiti_tls::client_config_builder_with_details(
        tahiti_tls::crypto_provider(),
        Arc::new(ClockTimeProvider::new(Arc::new(clock.clone()))),
    )
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from(host.to_owned()).expect("server name"),
            tunnel,
        )
        .await
}

impl Https {
    pub async fn open(
        tunnel: EgressTunnel,
        identity: &EgressIdentity,
        host: &str,
        clock: &FakeClock,
    ) -> Self {
        let tls = inner_tls(tunnel, identity, host, clock, &[b"http/1.1"])
            .await
            .expect("the guest trusts the minted destination certificate");
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("http handshake");
        tokio::spawn(connection);
        Self {
            sender,
            host: host.to_owned(),
        }
    }

    pub async fn get(&mut self, path: &str) -> Result<Reply, hyper::Error> {
        let request = Request::get(path)
            .header("host", self.host.clone())
            .body(Full::new(Bytes::new()))
            .expect("request");
        self.send(request).await
    }

    pub async fn post(&mut self, path: &str, body: Vec<u8>) -> Result<Reply, hyper::Error> {
        let request = Request::post(path)
            .header("host", self.host.clone())
            .body(Full::new(Bytes::from(body)))
            .expect("request");
        self.send(request).await
    }

    pub async fn send(&mut self, request: Request<Full<Bytes>>) -> Result<Reply, hyper::Error> {
        let response = self.sender.send_request(request).await?;
        let status = response.status();
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = response.into_body().collect().await?.to_bytes();
        Ok(Reply {
            status,
            location,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}
