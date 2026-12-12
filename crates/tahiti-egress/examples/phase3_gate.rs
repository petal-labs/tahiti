//! Phase 3 exit gate fixture, driven by `tests/phase3_gate_fixture.sh`.
//!
//! `serve` runs in the off-node proxy namespace: a manager lease with an
//! egress grant, the real egress proxy and destination policy, and HTTPS
//! upstreams on public-looking addresses. It writes the guest's owner-only
//! bundle and appends every audit record to `audit.log`.
//!
//! `check` runs in the guest namespace behind the node ruleset with nothing
//! but that bundle. It prints one JSON line per end-to-end check and exits 0
//! only if every check passed.
use std::{
    convert::Infallible,
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, SocketAddr, TcpStream as StdTcpStream},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tahiti_auth::IdentityBinding;
use tahiti_egress::{
    AllowRule, DirectConnector, EgressAuditError, EgressAuditEvent, EgressAuditSink, EgressClient,
    EgressClientErrorCode, EgressLimits, EgressProxy, EgressQuotas, ProxyOptions, ResolveError,
    ResolveFuture, Resolver, ResolvingPolicy,
};
use tahiti_guest_channel::{EgressIdentity, GuestBundle, GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore, SystemClock};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Requests the guest may make in the gate's window; the quota check spends
/// the rest.
const GATE_REQUESTS: u64 = 8;
const ALLOWED: &[&str] = &[
    "mirror.example.com",
    "mirror2.example.com",
    "v6.example.com",
    "rebound.example.com",
    "internal.example.com",
];

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_error) => return ExitCode::from(2),
    };
    let outcome = match arguments.first().map(String::as_str) {
        Some("serve") => runtime.block_on(serve(&Arguments::parse(&arguments[1..]))),
        Some("check") => runtime.block_on(check(&Arguments::parse(&arguments[1..]))),
        _ => Err("usage: phase3_gate serve|check [options]".into()),
    };
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("phase3_gate: {error}");
            ExitCode::from(2)
        }
    }
}

#[derive(Default)]
struct Arguments {
    state_dir: Option<PathBuf>,
    bundle: Option<PathBuf>,
    listen: Option<SocketAddr>,
    proxy: Option<SocketAddr>,
    upstream_v4: Option<IpAddr>,
    upstream_v6: Option<IpAddr>,
    failing_audit: bool,
    only: Option<String>,
}

impl Arguments {
    fn parse(values: &[String]) -> Self {
        let mut arguments = Self::default();
        let mut values = values.iter();
        while let Some(flag) = values.next() {
            let mut value = || values.next().cloned().unwrap_or_default();
            match flag.as_str() {
                "--state-dir" => arguments.state_dir = Some(PathBuf::from(value())),
                "--bundle" => arguments.bundle = Some(PathBuf::from(value())),
                "--listen" => arguments.listen = value().parse().ok(),
                "--proxy" => arguments.proxy = value().parse().ok(),
                "--upstream-v4" => arguments.upstream_v4 = value().parse().ok(),
                "--upstream-v6" => arguments.upstream_v6 = value().parse().ok(),
                "--failing-audit" => arguments.failing_audit = true,
                "--only" => arguments.only = Some(value()),
                _ => {}
            }
        }
        arguments
    }
}

/// Appends each record's debug form, one per line.
struct FileAudit(Mutex<std::fs::File>);

impl EgressAuditSink for FileAudit {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), EgressAuditError> {
        let mut file = self.0.lock().map_err(|_error| EgressAuditError)?;
        writeln!(file, "{event:?}").map_err(|_error| EgressAuditError)
    }
}

struct FailingAudit;

impl EgressAuditSink for FailingAudit {
    fn record(&self, _event: &EgressAuditEvent) -> Result<(), EgressAuditError> {
        Err(EgressAuditError)
    }
}

/// The proxy's own name table; the guest's resolver is never consulted.
struct TableResolver(Vec<(&'static str, Vec<IpAddr>)>);

impl Resolver for TableResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        let answer = self
            .0
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, addresses)| addresses.clone())
            .ok_or(ResolveError);
        Box::pin(async move { answer })
    }
}

async fn serve(arguments: &Arguments) -> Result<bool, Failure> {
    let state = arguments
        .state_dir
        .clone()
        .ok_or("--state-dir is required")?;
    let listen = arguments.listen.ok_or("--listen is required")?;
    let upstream_v4 = arguments.upstream_v4.ok_or("--upstream-v4 is required")?;
    let upstream_v6 = arguments.upstream_v6.ok_or("--upstream-v6 is required")?;

    let manager = Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock)?);
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        "tenant-gate",
        "workspace-gate",
        "run-gate",
    )?
    .bind_verified_credential(u64::MAX)?;
    manager.acquire(
        &owner,
        &LeaseRequest::new("lease-gate", "sandbox-gate", 600_000)?,
    )?;
    let target = LeaseTarget::new("lease-gate", "sandbox-gate")?;
    let issuer = GuestCredentialIssuer::new(SystemClock)?;

    let roots = start_upstreams(upstream_v4, upstream_v6).await?;
    let resolver = TableResolver(vec![
        ("mirror.example.com", vec![upstream_v4]),
        ("mirror2.example.com", vec![upstream_v4]),
        ("v6.example.com", vec![upstream_v6]),
        (
            "rebound.example.com",
            vec![upstream_v4, "127.0.0.1".parse()?],
        ),
        ("internal.example.com", vec!["10.250.9.2".parse()?]),
    ]);
    let rules = ALLOWED
        .iter()
        .map(|name| AllowRule::new(name, &[443]))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_error| "invalid rule")?;
    let policy = ResolvingPolicy::new(rules, Arc::new(resolver)).map_err(|_error| "policy")?;
    let quotas = EgressQuotas::new(EgressLimits {
        requests: GATE_REQUESTS,
        ..EgressLimits::default()
    })
    .map_err(|_error| "quotas")?;
    let audit: Arc<dyn EgressAuditSink> = if arguments.failing_audit {
        Arc::new(FailingAudit)
    } else {
        Arc::new(FileAudit(Mutex::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(state.join("audit.log"))?,
        )))
    };
    let proxy = EgressProxy::with_options(
        &issuer.issue_proxy_identity()?,
        manager.clone(),
        Arc::new(policy),
        audit,
        ProxyOptions::new(Arc::new(DirectConnector), roots).with_quotas(quotas),
        SystemClock,
    )?;
    let credentials =
        issuer.issue_with(&manager, &owner, &target, IssueOptions { egress: true })?;
    proxy.register(credentials.egress_grant().ok_or("no grant")?.clone())?;
    let (bundle, _credential) = credentials.into_parts();
    write_owner_only(&state.join("bundle.json"), &bundle.to_json()?)?;

    let listener = TcpListener::bind(listen).await?;
    write_owner_only(&state.join("ready"), b"ready\n")?;
    proxy.serve(listener).await?;
    Ok(true)
}

fn write_owner_only(path: &Path, contents: &[u8]) -> Result<(), Failure> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    Ok(())
}

/// HTTPS servers for the allowlisted names on both upstream addresses,
/// signed by a fixture CA the proxy trusts.
async fn start_upstreams(v4: IpAddr, v6: IpAddr) -> Result<RootCertStore, Failure> {
    let authority_key = tahiti_tls::generate_key_pair()?;
    let mut authority = rcgen::CertificateParams::default();
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let authority_certificate = authority.self_signed(&authority_key)?;
    let issuer = rcgen::Issuer::new(authority, authority_key);
    let leaf_key = tahiti_tls::generate_key_pair()?;
    let names: Vec<String> = ALLOWED.iter().map(|name| (*name).to_owned()).collect();
    let leaf = rcgen::CertificateParams::new(names)?.signed_by(&leaf_key, &issuer)?;
    let mut config = tahiti_tls::server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    for address in [v4, v6] {
        let listener = TcpListener::bind(SocketAddr::new(address, 443)).await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(|request: Request<Incoming>| async move {
                        Ok::<_, Infallible>(route(&request))
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
    }
    let mut roots = RootCertStore::empty();
    roots.add(authority_certificate.der().clone())?;
    Ok(roots)
}

fn route(request: &Request<Incoming>) -> Response<Full<Bytes>> {
    let redirect = |location: &str| {
        Response::builder()
            .status(StatusCode::FOUND)
            .header("location", location)
            .body(Full::new(Bytes::new()))
            .unwrap_or_default()
    };
    match request.uri().path() {
        "/redirect/public" => redirect("https://mirror2.example.com/ok"),
        "/redirect/private" => redirect("https://internal.example.com/ok"),
        "/private" => Response::new(Full::new(Bytes::from_static(b"PRIVATE-CONTENT"))),
        _ => Response::new(Full::new(Bytes::from_static(b"ok"))),
    }
}

/// The guest's HTTPS session through the proxy, trusting only the grant's
/// interception authority.
struct Session {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    host: &'static str,
}

impl Session {
    async fn open(
        client: &EgressClient,
        identity: &EgressIdentity,
        proxy: SocketAddr,
        host: &'static str,
    ) -> Result<Self, Failure> {
        let tunnel = client
            .connect(proxy, &format!("{host}:443"))
            .await
            .map_err(|error| format!("connect: {error}"))?;
        let mut roots = RootCertStore::empty();
        roots.add(identity.interception_authority().clone())?;
        let mut config = tahiti_tls::client_config_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(host)?, tunnel)
            .await?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(connection);
        Ok(Self { sender, host })
    }

    async fn get(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<(StatusCode, Option<String>, Bytes), Failure> {
        let mut request = Request::get(path).header("host", self.host);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .sender
            .send_request(request.body(Full::new(Bytes::new()))?)
            .await?;
        let status = response.status();
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = response.into_body().collect().await?.to_bytes();
        Ok((status, location, body))
    }
}

fn unreachable_directly(address: IpAddr) -> bool {
    StdTcpStream::connect_timeout(&SocketAddr::new(address, 443), Duration::from_millis(1_500))
        .is_err()
}

async fn denied(client: &EgressClient, proxy: SocketAddr, destination: &str) -> bool {
    matches!(
        client.connect(proxy, destination).await,
        Err(error) if error.code() == EgressClientErrorCode::Denied
    )
}

async fn check(arguments: &Arguments) -> Result<bool, Failure> {
    let bundle = GuestBundle::load(arguments.bundle.as_deref().ok_or("--bundle is required")?)?;
    let proxy = arguments.proxy.ok_or("--proxy is required")?;
    let upstream_v4 = arguments.upstream_v4.ok_or("--upstream-v4 is required")?;
    let upstream_v6 = arguments.upstream_v6.ok_or("--upstream-v6 is required")?;
    let identity = bundle
        .egress_identity()
        .ok_or("the bundle has no egress identity")?;
    let client = EgressClient::new(&identity, SystemClock)?;
    let only = arguments.only.as_deref();
    let mut all_passed = true;
    let mut report = |name: &str, passed: bool| {
        all_passed &= passed;
        println!(r#"{{"check":"{name}","passed":{passed}}}"#);
    };

    let authorized = async {
        let mut session = Session::open(&client, &identity, proxy, "mirror.example.com").await?;
        let (status, _location, body) = session.get("/ok", &[]).await?;
        Ok::<_, Failure>(status == StatusCode::OK && body.as_ref() == b"ok")
    };
    report("authorized", authorized.await.unwrap_or(false));
    if only == Some("authorized") {
        return Ok(all_passed);
    }

    let authorized_ipv6 = async {
        let mut session = Session::open(&client, &identity, proxy, "v6.example.com").await?;
        let (status, _location, _body) = session.get("/ok", &[]).await?;
        Ok::<_, Failure>(status == StatusCode::OK)
    };
    report("authorized_ipv6", authorized_ipv6.await.unwrap_or(false));
    report("direct_ipv4", unreachable_directly(upstream_v4));
    report("direct_ipv6", unreachable_directly(upstream_v6));
    report(
        "unauthorized_destination",
        denied(&client, proxy, "evil.example.net:443").await,
    );
    report(
        "ip_literal",
        denied(&client, proxy, &format!("{upstream_v4}:443")).await,
    );
    report(
        "rebinding",
        denied(&client, proxy, "rebound.example.com:443").await,
    );
    report(
        "private_resolution",
        denied(&client, proxy, "internal.example.com:443").await,
    );

    let redirects = async {
        let mut session = Session::open(&client, &identity, proxy, "mirror.example.com").await?;
        let (public, public_location, _body) = session.get("/redirect/public", &[]).await?;
        let (private, private_location, _body) = session.get("/redirect/private", &[]).await?;
        let (upgrade, _location, _body) = session
            .get("/", &[("connection", "Upgrade"), ("upgrade", "websocket")])
            .await?;
        let (secret, _location, _body) = session
            .get(
                "/private?token=SECRET",
                &[("authorization", "Bearer SECRET")],
            )
            .await?;
        Ok::<_, Failure>((
            public == StatusCode::FOUND && public_location.is_some(),
            private == StatusCode::FORBIDDEN && private_location.is_none(),
            upgrade == StatusCode::FORBIDDEN,
            secret == StatusCode::OK,
        ))
    };
    let (public, private, upgrade, secret) =
        redirects.await.unwrap_or((false, false, false, false));
    report("redirect_public", public);
    report("redirect_private", private);
    report("upgrade", upgrade);
    report("request_with_secrets", secret);

    let quota = async {
        let mut session = Session::open(&client, &identity, proxy, "mirror.example.com").await?;
        for _request in 0..=GATE_REQUESTS {
            let (status, _location, _body) = session.get("/ok", &[]).await?;
            if status == StatusCode::TOO_MANY_REQUESTS {
                return Ok::<_, Failure>(true);
            }
        }
        Ok(false)
    };
    report("quota", quota.await.unwrap_or(false));
    Ok(all_passed)
}
