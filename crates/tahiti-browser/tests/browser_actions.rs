use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    BrowserAuditDecision, BrowserBroker, BrowserEgressProvider, BrowserEgressRoute,
    BrowserElementId, BrowserError, BrowserErrorCode, BrowserLimits, BrowserProfileKeyReference,
    BrowserRequest, BrowserResponse, BrowserRetrySafety, BrowserSessionId, EgressRouteError,
    FakeAction, FakeBrowserLauncher, FakeClickEffect, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider, NavigationUrl, SnapshotNode,
};
use tahiti_driver::{
    CancellationToken, ReconcileDriver, ReconcileFuture, ReconcileObservation, ReconcileTarget,
};
use tahiti_guest_channel::{GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{
    LeaseManager, LeaseRequest, LeaseTarget, MemoryLifecycleAuditSink, MemoryStateStore,
    SystemClock,
};

/// A cluster on which the released sandbox is already gone.
struct AbsentSandbox;

impl ReconcileDriver for AbsentSandbox {
    fn observe<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async { Ok(None) })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Reaps the released sandbox so its ID can be leased again.
fn reconcile_released(leases: &LeaseManager<MemoryStateStore, SystemClock>) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(leases.reconcile_once(
            &AbsentSandbox,
            &MemoryLifecycleAuditSink::new(),
            &CancellationToken::new(),
        ))
        .expect("reconcile released sandbox");
}

const LEASE_MS: u64 = 600_000;
const FORM_URL: &str = "https://forms.example.com/form";

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-actions-test-{}-{}",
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

fn identity(run: &str) -> AuthorizationContext {
    IdentityBinding::new(
        &format!("spiffe://tahiti.test/workload/{run}"),
        "tenant-a",
        "workspace-a",
        run,
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX / 2)
    .expect("credential")
}

/// Issues real lease-bound egress identities, as the manager would, and
/// records each request. The proxy address is never dialed by the fake browser.
struct TestEgress {
    manager: Arc<LeaseManager<MemoryStateStore, SystemClock>>,
    issuer: GuestCredentialIssuer<SystemClock>,
    routes: Mutex<Vec<String>>,
    failing: AtomicBool,
}

impl BrowserEgressProvider for TestEgress {
    fn route(
        &self,
        authorization: &AuthorizationContext,
        lease: &LeaseTarget,
    ) -> Result<BrowserEgressRoute, EgressRouteError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(EgressRouteError);
        }
        self.routes
            .lock()
            .expect("routes")
            .push(lease.lease_id().to_owned());
        let issued = self
            .issuer
            .issue_with(
                &self.manager,
                authorization,
                lease,
                IssueOptions { egress: true },
            )
            .map_err(|_error| EgressRouteError)?;
        let (bundle, _credential) = issued.into_parts();
        let identity = bundle.egress_identity().ok_or(EgressRouteError)?;
        let proxy: SocketAddr = "127.0.0.1:1".parse().expect("address");
        BrowserEgressRoute::new(proxy, identity, u64::MAX / 4)
    }
}

/// A form page in CDP accessibility shape; backend IDs double as targets.
fn form_tree() -> Value {
    let node = |id: u32, role: &str, name: &str, children: &[u32]| {
        json!({
            "nodeId": id.to_string(),
            "role": {"type": "role", "value": role},
            "name": {"type": "computedString", "value": name},
            "childIds": children.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "backendDOMNodeId": id,
        })
    };
    json!([
        node(1, "RootWebArea", "Order form", &[2, 3, 4, 5, 6]),
        node(2, "textbox", "Customer name", &[]),
        node(3, "combobox", "Size", &[]),
        node(4, "checkbox", "Extra cheese", &[]),
        node(5, "button", "Submit order", &[]),
        node(6, "link", "Other site", &[]),
    ])
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    SystemClock,
>;

struct Fixture {
    broker: Broker,
    launcher: FakeBrowserLauncher,
    egress: Arc<TestEgress>,
    audit: Arc<MemoryBrowserAuditSink>,
    leases: Arc<LeaseManager<MemoryStateStore, SystemClock>>,
    owner: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    _directory: TestDirectory,
}

fn fixture() -> Fixture {
    let directory = TestDirectory::new();
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("leases"));
    let egress = Arc::new(TestEgress {
        manager: leases.clone(),
        issuer: GuestCredentialIssuer::new(SystemClock).expect("issuer"),
        routes: Mutex::new(Vec::new()),
        failing: AtomicBool::new(false),
    });
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(form_tree());
    let audit = Arc::new(MemoryBrowserAuditSink::new());
    let keys = MemoryBrowserProfileKeyProvider::try_new([(
        ("tenant-a", "workspace-a"),
        BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
    )])
    .expect("keys");
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        keys,
        SystemClock,
        audit.clone(),
        leases.clone(),
        BrowserLimits::default(),
    )
    .with_egress(egress.clone());
    let owner = identity("run-a");
    leases
        .acquire(
            &owner,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let (session_id, _page) = broker
        .start_blank_page(&owner, &CancellationToken::new())
        .expect("start");
    Fixture {
        broker,
        launcher,
        egress,
        audit,
        leases,
        owner,
        session_id,
        lease: LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
        _directory: directory,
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

impl Fixture {
    fn request(&self, operation: &str, extra: &Value) -> BrowserRequest {
        let mut request = json!({
            "operation": operation,
            "session_id": self.session_id.as_str(),
            "lease_id": self.lease.lease_id(),
            "sandbox_id": self.lease.sandbox_id(),
        });
        for (key, value) in extra.as_object().expect("object") {
            request[key] = value.clone();
        }
        BrowserRequest::from_json(request.to_string().as_bytes()).expect("typed request")
    }

    fn handle(&self, operation: &str, extra: &Value) -> Result<BrowserResponse, BrowserError> {
        self.broker.handle(
            &self.owner,
            &self.request(operation, extra),
            &CancellationToken::new(),
        )
    }

    fn navigate(&self, url: &str) -> Result<BrowserResponse, BrowserError> {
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
            .expect("element id")
            .clone()
    }

    fn act(
        &self,
        operation: &str,
        element: &BrowserElementId,
        extra: &Value,
    ) -> Result<BrowserResponse, BrowserError> {
        let mut extra = extra.clone();
        extra["element_id"] = json!(element.as_str());
        self.handle(operation, &extra)
    }

    fn decisions(&self) -> Vec<BrowserAuditDecision> {
        self.audit
            .events()
            .expect("events")
            .iter()
            .map(tahiti_browser::BrowserAuditEvent::decision)
            .collect()
    }
}

fn page_url(response: &BrowserResponse) -> String {
    match response {
        BrowserResponse::ActionCompleted { page, .. } => page.url().to_owned(),
        other => panic!("unexpected response: {other:?}"),
    }
}

#[test]
fn typed_actions_complete_a_form_and_are_each_authorized_and_audited() {
    let fixture = fixture();
    let response = fixture
        .navigate("https://forms.example.com/form?token=abc123#section")
        .expect("navigate");
    assert_eq!(
        page_url(&response),
        FORM_URL,
        "query and fragment never returned"
    );

    let name = fixture.element("textbox", "Customer name");
    fixture
        .act("type_text", &name, &json!({"text": "Ada Lovelace"}))
        .expect("type");
    let size = fixture.element("combobox", "Size");
    fixture
        .act("select_option", &size, &json!({"option": "Large"}))
        .expect("select");
    let cheese = fixture.element("checkbox", "Extra cheese");
    fixture.act("click", &cheese, &json!({})).expect("check");
    fixture.launcher.on_click(
        5,
        FakeClickEffect::Navigate("https://forms.example.com/submit".to_owned()),
    );
    let submit = fixture.element("button", "Submit order");
    let submitted = fixture.act("click", &submit, &json!({})).expect("submit");
    assert_eq!(page_url(&submitted), "https://forms.example.com/submit");

    assert_eq!(
        fixture.launcher.actions(),
        [
            FakeAction::Navigate("https://forms.example.com/form?token=abc123#section".to_owned()),
            FakeAction::Type(2, "Ada Lovelace".to_owned()),
            FakeAction::Select(3, "Large".to_owned()),
            FakeAction::Click(4),
            FakeAction::Click(5),
        ]
    );
    let decisions = fixture.decisions();
    for expected in [
        BrowserAuditDecision::NavigateAuthorized,
        BrowserAuditDecision::TypeAuthorized,
        BrowserAuditDecision::SelectAuthorized,
        BrowserAuditDecision::ClickAuthorized,
    ] {
        assert!(decisions.contains(&expected), "missing {expected:?}");
    }
    assert!(!decisions.contains(&BrowserAuditDecision::Denied));
    assert_eq!(
        *fixture.egress.routes.lock().expect("routes"),
        ["lease-a"],
        "one lease-bound egress route is reused across actions"
    );
    let events = format!("{:?}", fixture.audit.events().expect("events"));
    assert!(!events.contains("Ada"), "typed text never audited");
}

#[test]
fn action_schema_rejects_unsafe_urls_scripts_raw_cdp_and_oversized_input() {
    let session = format!("bsess_{}", "a".repeat(32));
    let element = format!("bel_{}", "b".repeat(32));
    let base = json!({
        "session_id": session,
        "lease_id": "lease-a",
        "sandbox_id": "sandbox-a",
    });
    let with = |operation: &str, extra: Value| {
        let mut request = base.clone();
        request["operation"] = json!(operation);
        for (key, value) in extra.as_object().expect("object") {
            request[key] = value.clone();
        }
        request.to_string()
    };
    let mut invalid = Vec::new();
    for url in [
        "javascript:alert(document.cookie)",
        "data:text/html,<script>1</script>",
        "file:///etc/passwd",
        "http://forms.example.com/form",
        "chrome://settings",
        "about:blank",
        "blob:https://forms.example.com/1",
        "https://user:secret@forms.example.com/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.169.254/latest/meta-data",
        "https://2130706433/",
        "https://localhost/",
        "https://forms.example.com:8443/",
        "https://forms.example.com\\@evil.example.net/",
        "https://forms.example.com/a b",
        "https://forms.example.com/\u{0007}",
        "https://forms.example.com./",
        "https:///nohost",
        "",
    ] {
        invalid.push(with("navigate", json!({"url": url})));
    }
    invalid.push(with(
        "navigate",
        json!({"url": format!("https://forms.example.com/{}", "a".repeat(2_100))}),
    ));
    invalid.push(with("navigate", json!({"url": FORM_URL, "referrer": "x"})));
    invalid.push(with("evaluate", json!({"expression": "document.cookie"})));
    invalid.push(with("execute_script", json!({"script": "1"})));
    invalid.push(with("cdp", json!({"method": "Network.getAllCookies"})));
    invalid.push(with("click", json!({"selector": "#submit"})));
    invalid.push(with(
        "click",
        json!({"element_id": element, "x": 10, "y": 10}),
    ));
    invalid.push(with(
        "type_text",
        json!({"element_id": element, "text": "a".repeat(1_025)}),
    ));
    invalid.push(with(
        "type_text",
        json!({"element_id": element, "text": "line\u{0000}break"}),
    ));
    invalid.push(with("type_text", json!({"element_id": element})));
    invalid.push(with(
        "select_option",
        json!({"element_id": element, "option": "o".repeat(257)}),
    ));
    invalid.push(with(
        "select_option",
        json!({"element_id": element, "option": ""}),
    ));
    for raw in &invalid {
        let error = BrowserRequest::from_json(raw.as_bytes()).expect_err(raw);
        assert_eq!(error.code(), BrowserErrorCode::InvalidRequest, "{raw}");
    }

    let url = NavigationUrl::parse("https://Forms.Example.com/form?q=1#x").expect("valid");
    assert_eq!(url.origin(), "https://forms.example.com");
    for (same, other) in [
        (
            "https://forms.example.com/a",
            "https://forms.example.com/b?c=d",
        ),
        (
            "https://forms.example.com/",
            "https://forms.example.com:443/x",
        ),
    ] {
        assert_eq!(
            NavigationUrl::parse(same).expect("same").origin(),
            NavigationUrl::parse(other).expect("other").origin()
        );
    }
    assert_ne!(
        NavigationUrl::parse("https://forms.example.com/")
            .expect("a")
            .origin(),
        NavigationUrl::parse("https://login.forms.example.com/")
            .expect("b")
            .origin(),
        "subdomains are other origins"
    );
}

#[test]
fn cross_origin_redirects_and_egress_refusals_have_stable_errors() {
    let fixture = fixture();
    fixture.launcher.redirect(
        "https://forms.example.com/redirect-cross",
        "https://other.example.com/landing",
    );
    let error = fixture
        .navigate("https://forms.example.com/redirect-cross")
        .expect_err("cross-origin redirect");
    assert_eq!(error.code(), BrowserErrorCode::NavigationDenied);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
    assert_eq!(
        fixture.decisions().last(),
        Some(&BrowserAuditDecision::Denied)
    );

    fixture.launcher.redirect(
        "https://forms.example.com/old",
        "https://forms.example.com/form",
    );
    let response = fixture
        .navigate("https://forms.example.com/old")
        .expect("same-origin redirect");
    assert_eq!(page_url(&response), FORM_URL);

    fixture
        .launcher
        .deny_navigation("https://blocked.example.net/");
    let error = fixture
        .navigate("https://blocked.example.net/")
        .expect_err("egress denial");
    assert_eq!(error.code(), BrowserErrorCode::NavigationDenied);
    assert_eq!(error.to_string(), "browser navigation was denied");

    fixture
        .launcher
        .fail_navigation("https://down.example.com/");
    let error = fixture
        .navigate("https://down.example.com/")
        .expect_err("upstream failure");
    assert_eq!(error.code(), BrowserErrorCode::NavigationFailed);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    assert_eq!(error.to_string(), "browser navigation failed");
}

#[test]
fn click_initiated_cross_origin_navigation_and_popups_are_denied() {
    let fixture = fixture();
    fixture.navigate(FORM_URL).expect("navigate");
    fixture.launcher.on_click(
        6,
        FakeClickEffect::Navigate("https://other.example.com/landing".to_owned()),
    );
    let link = fixture.element("link", "Other site");
    let error = fixture
        .act("click", &link, &json!({}))
        .expect_err("cross-origin click");
    assert_eq!(error.code(), BrowserErrorCode::NavigationDenied);

    fixture.navigate(FORM_URL).expect("navigate back");
    fixture.launcher.on_click(5, FakeClickEffect::Popup);
    let button = fixture.element("button", "Submit order");
    let error = fixture
        .act("click", &button, &json!({}))
        .expect_err("popup");
    assert_eq!(error.code(), BrowserErrorCode::PopupDenied);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
    assert_eq!(
        fixture.decisions().last(),
        Some(&BrowserAuditDecision::Denied)
    );
}

#[test]
fn stale_wrong_role_foreign_and_unleased_element_actions_are_denied() {
    let fixture = fixture();
    fixture.navigate(FORM_URL).expect("navigate");
    let stale = fixture.element("button", "Submit order");
    let _superseding = fixture.element("button", "Submit order");
    let error = fixture
        .act("click", &stale, &json!({}))
        .expect_err("superseded id");
    assert_eq!(error.code(), BrowserErrorCode::ElementExpired);

    let button = fixture.element("button", "Submit order");
    let error = fixture
        .act("type_text", &button, &json!({"text": "x"}))
        .expect_err("type into button");
    assert_eq!(error.code(), BrowserErrorCode::ElementNotActionable);
    let name = fixture.element("textbox", "Customer name");
    let error = fixture
        .act("select_option", &name, &json!({"option": "Large"}))
        .expect_err("select on textbox");
    assert_eq!(error.code(), BrowserErrorCode::ElementNotActionable);
    let size = fixture.element("combobox", "Size");
    fixture.launcher.reject_option("Missing");
    let error = fixture
        .act("select_option", &size, &json!({"option": "Missing"}))
        .expect_err("unknown option");
    assert_eq!(error.code(), BrowserErrorCode::ElementNotActionable);

    let button = fixture.element("button", "Submit order");
    fixture.navigate(FORM_URL).expect("new document");
    let error = fixture
        .act("click", &button, &json!({}))
        .expect_err("previous document");
    assert_eq!(error.code(), BrowserErrorCode::ElementExpired);

    let button = fixture.element("button", "Submit order");
    let intruder = identity("run-other");
    let mut request = json!({
        "operation": "click",
        "session_id": fixture.session_id.as_str(),
        "lease_id": "lease-a",
        "sandbox_id": "sandbox-a",
        "element_id": button.as_str(),
    });
    let error = fixture
        .broker
        .handle(
            &intruder,
            &BrowserRequest::from_json(request.to_string().as_bytes()).expect("request"),
            &CancellationToken::new(),
        )
        .expect_err("foreign run");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);

    fixture
        .leases
        .release(&fixture.owner, &fixture.lease)
        .expect("release");
    let error = fixture
        .act("click", &button, &json!({}))
        .expect_err("released lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);
    let error = fixture.navigate(FORM_URL).expect_err("released lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);

    request["lease_id"] = json!("lease-b");
    reconcile_released(&fixture.leases);
    fixture
        .leases
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-b", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("replacement lease");
    let error = fixture
        .broker
        .handle(
            &fixture.owner,
            &BrowserRequest::from_json(request.to_string().as_bytes()).expect("request"),
            &CancellationToken::new(),
        )
        .expect_err("element bound to previous lease");
    assert_eq!(error.code(), BrowserErrorCode::ElementExpired);

    let performed: Vec<FakeAction> = fixture
        .launcher
        .actions()
        .into_iter()
        .filter(|action| !matches!(action, FakeAction::Navigate(_)))
        .collect();
    assert!(performed.is_empty(), "no denied action reached the browser");
}

#[test]
fn egress_audit_browser_and_cancellation_failures_fail_closed() {
    let fixture = fixture();
    fixture.egress.failing.store(true, Ordering::Release);
    let error = fixture.navigate(FORM_URL).expect_err("egress outage");
    assert_eq!(error.code(), BrowserErrorCode::EgressUnavailable);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    assert_eq!(fixture.launcher.actions(), Vec::<FakeAction>::new());
    fixture.egress.failing.store(false, Ordering::Release);

    fixture.audit.fail();
    let error = fixture.navigate(FORM_URL).expect_err("audit outage");
    assert_eq!(error.code(), BrowserErrorCode::AuditUnavailable);
    assert_eq!(fixture.launcher.actions(), Vec::<FakeAction>::new());
    fixture.audit.recover();

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .broker
        .handle(
            &fixture.owner,
            &fixture.request("navigate", &json!({"url": FORM_URL})),
            &cancelled,
        )
        .expect_err("cancelled");
    assert_eq!(error.code(), BrowserErrorCode::Cancelled);

    fixture.navigate(FORM_URL).expect("navigate");
    let button = fixture.element("button", "Submit order");
    fixture.launcher.fail_actions();
    let error = fixture
        .act("click", &button, &json!({}))
        .expect_err("browser failure during click");
    assert_eq!(error.code(), BrowserErrorCode::BrowserUnavailable);
    assert_eq!(
        error.retry_safety(),
        BrowserRetrySafety::Unsafe,
        "a click may have happened; never retried blindly"
    );
}

#[test]
fn egress_routes_follow_the_lease_on_every_action() {
    let fixture = fixture();
    fixture.navigate(FORM_URL).expect("navigate on lease a");
    fixture
        .leases
        .release(&fixture.owner, &fixture.lease)
        .expect("release");
    reconcile_released(&fixture.leases);
    fixture
        .leases
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-b", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease b");
    let lease_b = json!({
        "operation": "navigate",
        "session_id": fixture.session_id.as_str(),
        "lease_id": "lease-b",
        "sandbox_id": "sandbox-a",
        "url": FORM_URL,
    });
    fixture
        .broker
        .handle(
            &fixture.owner,
            &BrowserRequest::from_json(lease_b.to_string().as_bytes()).expect("request"),
            &CancellationToken::new(),
        )
        .expect("navigate on lease b");
    assert_eq!(
        *fixture.egress.routes.lock().expect("routes"),
        ["lease-a", "lease-b"]
    );
}

#[test]
fn brokers_without_egress_deny_navigation() {
    let directory = TestDirectory::new();
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("leases"));
    let broker = BrowserBroker::new(
        FakeBrowserLauncher::new(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        SystemClock,
        Arc::new(MemoryBrowserAuditSink::new()),
        leases.clone(),
        BrowserLimits::default(),
    );
    let owner = identity("run-a");
    leases
        .acquire(
            &owner,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let (session_id, _page) = broker
        .start_blank_page(&owner, &CancellationToken::new())
        .expect("start");
    let error = broker
        .navigate(
            &owner,
            &session_id,
            &LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
            &NavigationUrl::parse(FORM_URL).expect("url"),
            &CancellationToken::new(),
        )
        .expect_err("no egress configured");
    assert_eq!(error.code(), BrowserErrorCode::EgressUnavailable);
}
