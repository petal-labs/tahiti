//! Real Chromium through the broker egress bridge and the real lease-bound
//! egress proxy. Set `TAHITI_CHROMIUM` (and `TAHITI_REQUIRE_CHROMIUM=1` in CI).
//!
//! The "public" site is a local HTTPS server reached the way the egress tests
//! reach one: a table resolver answers public addresses and the proxy's
//! upstream connector dials the local server in their place.
//! `TAHITI_PUBLIC_FORM_SITE=1` additionally runs a form on a real public site.

use std::{
    convert::Infallible,
    fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    BrowserBroker, BrowserEgressProvider, BrowserEgressRoute, BrowserElementId, BrowserError,
    BrowserErrorCode, BrowserLimits, BrowserProfileKeyReference, BrowserRequest, BrowserResponse,
    BrowserSessionId, ChromiumLauncher, EgressRouteError, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider, SnapshotNode,
};
use tahiti_driver::CancellationToken;
use tahiti_egress::{
    AllowRule, ConnectFuture, EgressAuditEvent, EgressDecision, EgressProxy, MemoryEgressAuditSink,
    ProxyOptions, ResolveFuture, Resolver, ResolvingPolicy, SystemResolver, UpstreamConnector,
};
use tahiti_guest_channel::{GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{
    Clock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore, SystemClock,
};
use tokio::{
    net::{TcpListener, TcpStream},
    runtime::Runtime,
};
use tokio_rustls::TlsAcceptor;

const SITE_NAMES: [&str; 3] = [
    "forms.example.com",
    "other.example.com",
    "internal.example.com",
];

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-navigation-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test directory");
        Self(path.canonicalize().expect("canonical test directory"))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn chromium() -> Option<PathBuf> {
    let configured = std::env::var_os("TAHITI_CHROMIUM").map(PathBuf::from);
    assert!(
        configured.is_some() || std::env::var("TAHITI_REQUIRE_CHROMIUM").as_deref() != Ok("1"),
        "TAHITI_REQUIRE_CHROMIUM=1 requires TAHITI_CHROMIUM"
    );
    configured
}

const FORM_PAGE: &str = r#"<!doctype html>
<html><head><title>Order form</title></head><body><main>
<h1>Pizza order</h1>
<form method="post" action="/submit">
<label>Customer name <input name="customer"></label>
<label>Size <select name="size"><option value="small">Small</option><option value="large">Large</option></select></label>
<label><input type="checkbox" name="cheese"> Extra cheese</label>
<button type="submit">Submit order</button>
</form>
<button type="button" onclick="window.open('https://forms.example.com/popup-target')">Open window</button>
<a href="https://forms.example.com/popup-link" target="_blank">New tab</a>
<a href="https://other.example.com/landing">Other site</a>
</main></body></html>"#;

/// One request the site received: host, method, path, and body.
type Hit = (String, String, String, String);

/// Local HTTPS site standing in for public servers.
struct Site {
    root: CertificateDer<'static>,
    address: SocketAddr,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Site {
    async fn start() -> Self {
        let authority_key = rcgen::KeyPair::generate().expect("key");
        let mut authority = rcgen::CertificateParams::default();
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let authority_certificate = authority.self_signed(&authority_key).expect("ca");
        let issuer = rcgen::Issuer::new(authority, authority_key);
        let leaf_key = rcgen::KeyPair::generate().expect("key");
        let leaf = rcgen::CertificateParams::new(
            SITE_NAMES
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .expect("params")
        .signed_by(&leaf_key, &issuer)
        .expect("leaf");
        let mut config = ServerConfig::builder()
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
        let hits = Arc::new(Mutex::new(Vec::new()));
        let recorded = hits.clone();
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |request: Request<Incoming>| {
                        let recorded = recorded.clone();
                        async move { Ok::<_, Infallible>(route(request, &recorded).await) }
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self {
            root: authority_certificate.der().clone(),
            address,
            hits,
        }
    }

    fn hits(&self) -> Vec<Hit> {
        self.hits.lock().expect("hits").clone()
    }
}

fn html(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .header("content-type", "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("response")
}

fn redirect(location: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header("location", location)
        .body(Full::new(Bytes::new()))
        .expect("response")
}

async fn route(request: Request<Incoming>, hits: &Mutex<Vec<Hit>>) -> Response<Full<Bytes>> {
    let host = request
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await.map_or_else(
        |_error| String::new(),
        |body| String::from_utf8_lossy(&body.to_bytes()).into_owned(),
    );
    hits.lock()
        .expect("hits")
        .push((host, method.clone(), path.clone(), body));
    match (method.as_str(), path.as_str()) {
        ("GET", "/form") => html(FORM_PAGE),
        ("POST", "/submit") => {
            html("<!doctype html><title>Thanks</title><main><h1>Order received</h1></main>")
        }
        ("GET", "/redirect-cross") => redirect("https://other.example.com/landing"),
        ("GET", "/redirect-private") => redirect("https://internal.example.com/secret"),
        ("GET", "/favicon.ico") => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("response"),
        _ => html("<!doctype html><title>Other</title><p>reached</p>"),
    }
}

struct TableResolver(Vec<(&'static str, IpAddr)>);

impl Resolver for TableResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        let answer = self
            .0
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, address)| vec![*address])
            .ok_or(tahiti_egress::ResolveError);
        Box::pin(async move { answer })
    }
}

/// Dials the local site in place of every pinned public address.
struct LocalConnector(SocketAddr);

impl UpstreamConnector for LocalConnector {
    fn connect(&self, _address: SocketAddr) -> ConnectFuture<'_> {
        Box::pin(TcpStream::connect(self.0))
    }
}

/// Issues and registers lease-bound egress grants, as the manager does.
struct ManagerEgress {
    manager: Arc<LeaseManager<MemoryStateStore, SystemClock>>,
    issuer: GuestCredentialIssuer<SystemClock>,
    proxy: EgressProxy,
    address: SocketAddr,
}

impl BrowserEgressProvider for ManagerEgress {
    fn route(
        &self,
        authorization: &AuthorizationContext,
        lease: &LeaseTarget,
    ) -> Result<BrowserEgressRoute, EgressRouteError> {
        let issued = self
            .issuer
            .issue_with(
                &self.manager,
                authorization,
                lease,
                IssueOptions { egress: true },
            )
            .map_err(|_error| EgressRouteError)?;
        self.proxy
            .register(issued.egress_grant().ok_or(EgressRouteError)?.clone())
            .map_err(|_error| EgressRouteError)?;
        let (bundle, _credential) = issued.into_parts();
        let identity = bundle.egress_identity().ok_or(EgressRouteError)?;
        let now = SystemClock
            .now_unix_ms()
            .map_err(|_error| EgressRouteError)?;
        BrowserEgressRoute::new(self.address, identity, now + 300_000)
    }
}

type LiveBroker = BrowserBroker<
    ChromiumLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    SystemClock,
>;

struct Live {
    broker: LiveBroker,
    owner: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    egress_audit: Arc<MemoryEgressAuditSink>,
    _directory: TestDirectory,
}

impl Live {
    fn start(
        runtime: &Runtime,
        executable: PathBuf,
        policy: ResolvingPolicy,
        options: ProxyOptions,
    ) -> Self {
        let manager =
            Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("manager"));
        let issuer = GuestCredentialIssuer::new(SystemClock).expect("issuer");
        let egress_audit = Arc::new(MemoryEgressAuditSink::new());
        let proxy = EgressProxy::with_options(
            &issuer.issue_proxy_identity().expect("proxy identity"),
            manager.clone(),
            Arc::new(policy),
            egress_audit.clone(),
            options,
            SystemClock,
        )
        .expect("proxy");
        let address = runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let serving = proxy.clone();
            tokio::spawn(async move { serving.serve(listener).await });
            address
        });
        let owner = IdentityBinding::new(
            "spiffe://tahiti.test/workload/browser-navigation",
            "tenant-live",
            "workspace-live",
            "run-live",
        )
        .expect("identity")
        .bind_verified_credential(u64::MAX / 2)
        .expect("credential");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-live", "sandbox-live", 600_000).expect("lease request"),
            )
            .expect("lease");
        let directory = TestDirectory::new();
        let broker = BrowserBroker::new(
            ChromiumLauncher::new(executable, Duration::from_secs(30)).expect("launcher"),
            LocalBrowserProfileStore::new(&directory.0).expect("store"),
            MemoryBrowserProfileKeyProvider::try_new([(
                ("tenant-live", "workspace-live"),
                BrowserProfileKeyReference::new("keyref_browser_live_0123456789abcdef")
                    .expect("key"),
            )])
            .expect("keys"),
            SystemClock,
            Arc::new(MemoryBrowserAuditSink::new()),
            manager.clone(),
            BrowserLimits::default(),
        )
        .with_egress(Arc::new(ManagerEgress {
            manager,
            issuer,
            proxy,
            address,
        }));
        let (session_id, _page) = broker
            .start_blank_page(&owner, &CancellationToken::new())
            .expect("start");
        Self {
            broker,
            owner,
            session_id,
            lease: LeaseTarget::new("lease-live", "sandbox-live").expect("target"),
            egress_audit,
            _directory: directory,
        }
    }

    fn handle(&self, operation: &str, extra: &serde_json::Value) -> Result<String, BrowserError> {
        let mut request = json!({
            "operation": operation,
            "session_id": self.session_id.as_str(),
            "lease_id": self.lease.lease_id(),
            "sandbox_id": self.lease.sandbox_id(),
        });
        for (key, value) in extra.as_object().expect("object") {
            request[key] = value.clone();
        }
        let response = self.broker.handle(
            &self.owner,
            &BrowserRequest::from_json(request.to_string().as_bytes()).expect("typed request"),
            &CancellationToken::new(),
        )?;
        match response {
            BrowserResponse::ActionCompleted { page } => Ok(page.url().to_owned()),
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn navigate(&self, url: &str) -> Result<String, BrowserError> {
        self.handle("navigate", &json!({"url": url}))
    }

    fn element(&self, role: &str, name: &str) -> BrowserElementId {
        let snapshot = self
            .broker
            .accessibility_snapshot(
                &self.owner,
                &self.session_id,
                &self.lease,
                &CancellationToken::new(),
            )
            .expect("snapshot");
        find(snapshot.root(), role, name)
            .and_then(SnapshotNode::element_id)
            .unwrap_or_else(|| panic!("no {role} {name:?} in snapshot"))
            .clone()
    }

    fn act(
        &self,
        operation: &str,
        element: &BrowserElementId,
        mut extra: serde_json::Value,
    ) -> Result<String, BrowserError> {
        extra["element_id"] = json!(element.as_str());
        self.handle(operation, &extra)
    }

    fn page_url(&self) -> String {
        self.broker
            .page_metadata(&self.owner, &self.session_id, &CancellationToken::new())
            .expect("metadata")
            .url()
            .to_owned()
    }

    fn egress_decisions(&self) -> Vec<EgressDecision> {
        self.egress_audit
            .events()
            .iter()
            .map(EgressAuditEvent::decision)
            .collect()
    }
}

fn find<'a>(node: &'a SnapshotNode, role: &str, name: &str) -> Option<&'a SnapshotNode> {
    if node.role() == role && node.name() == name {
        return Some(node);
    }
    node.children()
        .iter()
        .find_map(|child| find(child, role, name))
}

fn local_site_policy() -> ResolvingPolicy {
    let public: IpAddr = "93.184.215.14".parse().expect("ip");
    let second: IpAddr = "93.184.215.20".parse().expect("ip");
    let private: IpAddr = "10.0.0.5".parse().expect("ip");
    ResolvingPolicy::new(
        SITE_NAMES
            .iter()
            .map(|name| AllowRule::new(name, &[443]).expect("rule"))
            .collect(),
        Arc::new(TableResolver(vec![
            ("forms.example.com", public),
            ("other.example.com", second),
            ("internal.example.com", private),
        ])),
    )
    .expect("policy")
}

fn denied(result: Result<String, BrowserError>) -> BrowserErrorCode {
    result.expect_err("action must be denied").code()
}

#[test]
fn real_chromium_completes_a_public_form_through_the_egress_proxy() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let site = runtime.block_on(Site::start());
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start(
        &runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
    );

    let url = live
        .navigate("https://forms.example.com/form?ref=agent")
        .expect("navigate to the public form");
    assert_eq!(url, "https://forms.example.com/form");
    let name = live.element("textbox", "Customer name");
    live.act("type_text", &name, json!({"text": "Ada Lovelace"}))
        .expect("type name");
    let size_select = live.element("combobox", "Size");
    live.act("select_option", &size_select, json!({"option": "Large"}))
        .expect("select size");
    let cheese = live.element("checkbox", "Extra cheese");
    live.act("click", &cheese, json!({})).expect("tick box");
    let submit = live.element("button", "Submit order");
    let url = live.act("click", &submit, json!({})).expect("submit form");
    assert_eq!(url, "https://forms.example.com/submit");

    let submission = site
        .hits()
        .into_iter()
        .find(|(_host, method, path, _body)| method == "POST" && path == "/submit")
        .expect("form was posted");
    assert_eq!(submission.0, "forms.example.com");
    assert_eq!(submission.3, "customer=Ada+Lovelace&size=large&cheese=on");
    assert_eq!(
        denied(live.act("click", &submit, json!({}))),
        BrowserErrorCode::ElementExpired,
        "IDs from the form page do not survive the navigation"
    );
    assert!(
        live.egress_decisions().contains(&EgressDecision::Allowed),
        "traffic went through the egress proxy"
    );
}

#[test]
fn real_chromium_denies_cross_origin_private_disallowed_and_popup_escapes() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let site = runtime.block_on(Site::start());
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start(
        &runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
    );

    assert_eq!(
        denied(live.navigate("https://forms.example.com/redirect-cross")),
        BrowserErrorCode::NavigationDenied
    );
    assert_eq!(
        denied(live.navigate("https://forms.example.com/redirect-private")),
        BrowserErrorCode::NavigationDenied
    );
    assert_eq!(
        denied(live.navigate("https://unlisted.example.net/")),
        BrowserErrorCode::NavigationDenied
    );
    assert!(
        live.egress_decisions()
            .contains(&EgressDecision::DeniedByPolicy),
        "the egress proxy refused the unlisted destination"
    );

    live.navigate("https://forms.example.com/form")
        .expect("navigate to form");
    let other = live.element("link", "Other site");
    assert_eq!(
        denied(live.act("click", &other, json!({}))),
        BrowserErrorCode::NavigationDenied
    );

    live.navigate("https://forms.example.com/form")
        .expect("navigate back");
    for (role, name) in [("button", "Open window"), ("link", "New tab")] {
        let opener = live.element(role, name);
        assert_eq!(
            denied(live.act("click", &opener, json!({}))),
            BrowserErrorCode::PopupDenied,
            "{name} must not open a window"
        );
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(live.page_url(), "https://forms.example.com/form");
    }

    let hits = site.hits();
    for (host, _method, path, _body) in &hits {
        assert_ne!(host, "other.example.com", "cross-origin target was reached");
        assert_ne!(host, "internal.example.com", "private target was reached");
        assert!(
            !path.starts_with("/popup"),
            "popup escaped the session: {path}"
        );
    }
}

#[test]
fn real_public_site_form_through_system_egress() {
    if std::env::var("TAHITI_PUBLIC_FORM_SITE").as_deref() != Ok("1") {
        return;
    }
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let policy = ResolvingPolicy::new(
        vec![AllowRule::new("httpbin.org", &[443]).expect("rule")],
        Arc::new(SystemResolver),
    )
    .expect("policy");
    let live = Live::start(
        &runtime,
        executable,
        policy,
        ProxyOptions::system().expect("system roots"),
    );
    live.navigate("https://httpbin.org/forms/post")
        .expect("open public form");
    let name = live.element("textbox", "Customer name:");
    live.act("type_text", &name, json!({"text": "Ada Lovelace"}))
        .expect("type");
    let submit = live.element("button", "Submit order");
    let url = live.act("click", &submit, json!({})).expect("submit");
    assert_eq!(url, "https://httpbin.org/post");
}
