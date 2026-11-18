use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest, BrokerActionScope,
    BrokerAuthorizer, BrokerCancellationToken, BrokerIdentityScope, BrokerPolicy, BrokerRule,
    MemoryApprovalAuditSink, MemoryApprovalStateStore, MemoryBrokerAuditSink,
    MemoryRevocationAuditSink, MemoryRevocationStateStore, OAuthAccessToken, OAuthTokenError,
    OAuthTokenResolver, RevocationRegistry,
};
use tahiti_browser::{
    AUTOFILL_ACTION, AUTOFILL_CONNECTOR, AutofillField, BrokerAutofillAuthority,
    BrowserAuditDecision, BrowserBroker, BrowserElementId, BrowserError, BrowserErrorCode,
    BrowserLimits, BrowserProfileKeyReference, BrowserRequest, BrowserResponse, BrowserRetrySafety,
    BrowserSessionId, FakeAction, FakeBrowserLauncher, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider, SnapshotNode, TakeoverPolicy,
    login_secret,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_driver::CancellationToken;
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const SECOND_GRANT: &str = "grant_fedcba9876543210fedcba9876543210";
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const LOGIN_ORIGIN: &str = "https://login.example.com";
const LOGIN_URL: &str = "https://login.example.com/login";
const USERNAME: &str = "ada@example.com";
const PASSWORD: &str = "c0rrect horse! battery_staple#9";
const OPERATOR: &str = "spiffe://tahiti.test/user/operator";

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-autofill-test-{}-{}",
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

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

/// Trusted key-manager stand-in: returns the encoded login secret.
struct LoginResolver {
    clock: FakeClock,
    calls: AtomicUsize,
    failing: AtomicBool,
    /// Simulates the page changing while the secret is being resolved.
    on_resolve: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl OAuthTokenResolver for LoginResolver {
    fn resolve(
        &self,
        _credential: &CredentialReference,
        connector: &str,
        _cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        assert_eq!(connector, AUTOFILL_CONNECTOR);
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Some(hook) = self.on_resolve.lock().expect("hook").as_ref() {
            hook();
        }
        if self.failing.load(Ordering::Acquire) {
            return Err(OAuthTokenError::unavailable());
        }
        let now = tahiti_manager::Clock::now_unix_ms(&self.clock).expect("clock");
        login_secret(USERNAME, PASSWORD, now + 60_000)
            .map_err(|_error| OAuthTokenError::unavailable())
    }
}

/// A login page: username and password fields, a text field, and a button.
fn login_tree() -> Value {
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
        node(1, "RootWebArea", "Sign in", &[2, 3, 4, 5]),
        node(2, "textbox", "Email", &[]),
        node(3, "textbox", "Password", &[]),
        node(4, "textbox", "Nickname", &[]),
        node(5, "button", "Sign in", &[]),
    ])
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    FakeClock,
>;

type Authorizer = BrokerAuthorizer<MemoryStateStore, FakeClock>;

struct Fixture {
    broker: Arc<Broker>,
    launcher: FakeBrowserLauncher,
    clock: FakeClock,
    leases: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    authorizer: Arc<Authorizer>,
    ledger: Arc<ApprovalLedger<MemoryApprovalStateStore, FakeClock>>,
    revocations: Arc<RevocationRegistry<MemoryRevocationStateStore, FakeClock>>,
    resolver: Arc<LoginResolver>,
    audit: Arc<MemoryBrowserAuditSink>,
    broker_audit: Arc<MemoryBrokerAuditSink>,
    approval_audit: Arc<MemoryApprovalAuditSink>,
    owner: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    _directory: TestDirectory,
}

fn scope(field: AutofillField, destination: &str) -> BrokerActionScope {
    BrokerActionScope::new(
        CONNECTION,
        AUTOFILL_CONNECTOR,
        AUTOFILL_ACTION,
        field.resource(),
        destination,
    )
    .expect("scope")
}

/// The real Phase 4 credential-broker pieces, sharing the browser's leases.
#[allow(clippy::type_complexity)]
fn broker_pipeline(
    leases: &Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    clock: &FakeClock,
) -> (
    Arc<Authorizer>,
    Arc<ApprovalLedger<MemoryApprovalStateStore, FakeClock>>,
    Arc<RevocationRegistry<MemoryRevocationStateStore, FakeClock>>,
    Arc<MemoryBrokerAuditSink>,
    Arc<MemoryApprovalAuditSink>,
) {
    let identity_scope =
        BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope");
    let policy = BrokerPolicy::try_new([
        BrokerRule::new(
            identity_scope.clone(),
            scope(AutofillField::Username, LOGIN_ORIGIN),
        ),
        BrokerRule::new(identity_scope, scope(AutofillField::Password, LOGIN_ORIGIN)),
    ])
    .expect("policy");
    let catalog = CredentialCatalog::try_new([ApprovedCredential::new(
        "tenant-a",
        CONNECTION,
        AUTOFILL_CONNECTOR,
        "Example login",
    )
    .expect("credential")])
    .expect("catalog");
    let broker_audit = Arc::new(MemoryBrokerAuditSink::new());
    let authorizer = Arc::new(BrokerAuthorizer::with_shared_manager(
        leases.clone(),
        catalog,
        policy,
        broker_audit.clone(),
    ));
    let revocations = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("revocations"),
    );
    let approval_audit = Arc::new(MemoryApprovalAuditSink::new());
    let ledger = Arc::new(
        ApprovalLedger::open(
            MemoryApprovalStateStore::new(),
            clock.clone(),
            approval_audit.clone(),
            revocations.clone(),
        )
        .expect("ledger"),
    );
    (
        authorizer,
        ledger,
        revocations,
        broker_audit,
        approval_audit,
    )
}

fn fixture() -> Fixture {
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let (authorizer, ledger, revocations, broker_audit, approval_audit) =
        broker_pipeline(&leases, &clock);
    let resolver = Arc::new(LoginResolver {
        clock: clock.clone(),
        calls: AtomicUsize::new(0),
        failing: AtomicBool::new(false),
        on_resolve: Mutex::new(None),
    });
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(login_tree());
    launcher.set_field_kind(2, "email");
    launcher.set_field_kind(3, "password");
    launcher.set_field_kind(4, "text");
    let audit = Arc::new(MemoryBrowserAuditSink::new());
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        clock.clone(),
        audit.clone(),
        leases.clone(),
        BrowserLimits::default(),
    )
    .with_takeover(
        TakeoverPolicy::try_new([(OPERATOR, "tenant-a", "workspace-a")]).expect("policy"),
    )
    .with_autofill(Arc::new(BrokerAutofillAuthority::new(
        authorizer.clone(),
        ledger.clone(),
        resolver.clone(),
        clock.clone(),
    )));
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
    launcher.change_document("doc-login");
    launcher.set_page_url(LOGIN_URL);
    Fixture {
        broker: Arc::new(broker),
        launcher,
        clock,
        leases,
        authorizer,
        ledger,
        revocations,
        resolver,
        audit,
        broker_audit,
        approval_audit,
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
    /// The control plane's approval: authorize the exact fill once and
    /// issue a grant for it with `uses` and an absolute expiry.
    fn approve(&self, grant: &str, field: AutofillField, uses: u16, expires_at: u64) {
        let request =
            BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope(field, LOGIN_ORIGIN))
                .expect("request");
        let action = self
            .authorizer
            .authorize(&self.owner, &request)
            .expect("authorize for approval");
        let input = ApprovalInput::try_new(std::iter::empty::<(&str, &str)>(), b"").expect("input");
        self.ledger
            .issue(
                ApprovalGrant::for_action(grant, &action, &input, expires_at, uses).expect("grant"),
            )
            .expect("issue");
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
            .expect("element")
            .clone()
    }

    fn request(&self, element: &BrowserElementId, field: &str, grant: &str) -> BrowserRequest {
        let raw = json!({
            "operation": "autofill",
            "session_id": self.session_id.as_str(),
            "lease_id": "lease-a",
            "sandbox_id": "sandbox-a",
            "element_id": element.as_str(),
            "field": field,
            "request_id": REQUEST,
            "credential_id": CONNECTION,
            "grant_id": grant,
        });
        BrowserRequest::from_json(raw.to_string().as_bytes()).expect("typed request")
    }

    fn autofill(
        &self,
        element: &BrowserElementId,
        field: &str,
        grant: &str,
    ) -> Result<BrowserResponse, BrowserError> {
        self.broker.handle(
            &self.owner,
            &self.request(element, field, grant),
            &CancellationToken::new(),
        )
    }

    fn fills(&self) -> Vec<FakeAction> {
        self.launcher
            .actions()
            .into_iter()
            .filter(|action| matches!(action, FakeAction::Fill(..)))
            .collect()
    }
}

#[test]
fn approved_fill_types_the_broker_held_secret_without_returning_it() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Username, 1, NOW_MS + 60_000);
    fixture.approve(SECOND_GRANT, AutofillField::Password, 1, NOW_MS + 60_000);

    let email = fixture.element("textbox", "Email");
    let username = fixture
        .autofill(&email, "username", GRANT)
        .expect("fill username");
    let password_field = fixture.element("textbox", "Password");
    let password = fixture
        .autofill(&password_field, "password", SECOND_GRANT)
        .expect("fill password");

    assert_eq!(
        fixture.fills(),
        [
            FakeAction::Fill(2, digest(USERNAME)),
            FakeAction::Fill(3, digest(PASSWORD)),
        ],
        "the browser received exactly the broker-held values"
    );
    let snapshot = fixture
        .broker
        .accessibility_snapshot(
            &fixture.owner,
            &fixture.session_id,
            &fixture.lease,
            &CancellationToken::new(),
        )
        .expect("snapshot after fill");
    let surfaces = [
        serde_json::to_string(&username).expect("serialize"),
        serde_json::to_string(&password).expect("serialize"),
        serde_json::to_string(&snapshot).expect("serialize"),
        format!("{username:?}{password:?}{snapshot:?}"),
        format!("{:?}", fixture.audit.events().expect("events")),
        format!("{:?}", fixture.broker_audit.events()),
        format!("{:?}", fixture.approval_audit.events()),
    ];
    let encoded = STANDARD.encode(format!("{USERNAME}\0{PASSWORD}"));
    for surface in &surfaces {
        for secret in [PASSWORD, USERNAME, encoded.as_str(), "horse"] {
            assert!(
                !surface.contains(secret),
                "secret reached an output surface"
            );
        }
    }
    assert_eq!(
        serde_json::to_value(&password).expect("json")["result"],
        "action_completed"
    );
    let decisions: Vec<BrowserAuditDecision> = fixture
        .audit
        .events()
        .expect("events")
        .iter()
        .map(tahiti_browser::BrowserAuditEvent::decision)
        .collect();
    assert_eq!(
        decisions
            .iter()
            .filter(|decision| **decision == BrowserAuditDecision::AutofillAuthorized)
            .count(),
        2
    );
    assert_eq!(fixture.resolver.calls.load(Ordering::Acquire), 2);
}

#[test]
fn grants_are_single_use_exact_and_expire() {
    let fixture = fixture();
    let password_field = fixture.element("textbox", "Password");
    fixture.approve(GRANT, AutofillField::Password, 1, NOW_MS + 60_000);
    fixture
        .autofill(&password_field, "password", GRANT)
        .expect("first use");
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("replayed grant");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);

    let error = fixture
        .autofill(&password_field, "username", SECOND_GRANT)
        .expect_err("no grant for this field");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);

    fixture.approve(SECOND_GRANT, AutofillField::Username, 1, NOW_MS + 60_000);
    let error = fixture
        .autofill(&password_field, "password", SECOND_GRANT)
        .expect_err("grant for another field");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);

    let expiring = "grant_00000000000000000000000000000001";
    fixture.approve(expiring, AutofillField::Password, 1, NOW_MS + 1_000);
    fixture.clock.set(NOW_MS + 1_000);
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", expiring)
        .expect_err("expired grant");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);
    assert_eq!(
        fixture.fills().len(),
        1,
        "only the first approved fill happened"
    );
}

#[test]
fn fills_are_bound_to_the_page_origin_and_field_kind() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Password, 3, NOW_MS + 60_000);

    fixture
        .launcher
        .set_page_url("https://evil.example.net/login");
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("other origin");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);

    fixture
        .launcher
        .set_page_url("http://login.example.com/login");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("insecure origin");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);

    fixture.launcher.set_page_url(LOGIN_URL);
    let nickname = fixture.element("textbox", "Nickname");
    let error = fixture
        .autofill(&nickname, "password", GRANT)
        .expect_err("password into a plain text field");
    assert_eq!(error.code(), BrowserErrorCode::ElementNotActionable);
    let button = fixture.element("button", "Sign in");
    let error = fixture
        .autofill(&button, "password", GRANT)
        .expect_err("password into a button");
    assert_eq!(error.code(), BrowserErrorCode::ElementNotActionable);
    assert_eq!(
        fixture.fills(),
        Vec::<FakeAction>::new(),
        "nothing was typed anywhere"
    );
}

#[test]
fn page_change_during_resolution_cancels_the_fill() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Password, 1, NOW_MS + 60_000);
    let launcher = fixture.launcher.clone();
    *fixture.resolver.on_resolve.lock().expect("hook") = Some(Box::new(move || {
        launcher.change_document("doc-swapped");
        launcher.set_page_url("https://evil.example.net/phish");
    }));
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("page changed before typing");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
    assert_eq!(
        fixture.fills(),
        Vec::<FakeAction>::new(),
        "the secret never reached the new page"
    );
}

#[test]
fn lease_revocation_credential_and_audit_failures_fail_closed() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Password, 5, NOW_MS + 60_000);

    fixture.resolver.failing.store(true, Ordering::Release);
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("key manager outage");
    assert_eq!(error.code(), BrowserErrorCode::CredentialUnavailable);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    fixture.resolver.failing.store(false, Ordering::Release);

    fixture.audit.fail();
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("browser audit outage");
    assert_eq!(error.code(), BrowserErrorCode::AuditUnavailable);
    fixture.audit.recover();

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .broker
        .handle(
            &fixture.owner,
            &fixture.request(&password_field, "password", GRANT),
            &cancelled,
        )
        .expect_err("cancelled");
    assert_eq!(error.code(), BrowserErrorCode::Cancelled);

    fixture
        .revocations
        .revoke_grant(GRANT)
        .expect("revoke grant");
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("revoked grant");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);

    fixture.approve(SECOND_GRANT, AutofillField::Password, 1, NOW_MS + 60_000);
    fixture
        .leases
        .release(&fixture.owner, &fixture.lease)
        .expect("release lease");
    let error = fixture
        .autofill(&password_field, "password", SECOND_GRANT)
        .expect_err("released lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);

    let intruder = identity("run-other");
    let error = fixture
        .broker
        .handle(
            &intruder,
            &fixture.request(&password_field, "password", SECOND_GRANT),
            &CancellationToken::new(),
        )
        .expect_err("foreign run");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);
    assert_eq!(fixture.fills(), Vec::<FakeAction>::new());
}

#[test]
fn brokers_without_autofill_authority_refuse() {
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(login_tree());
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        clock,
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
    launcher.set_page_url(LOGIN_URL);
    let lease = LeaseTarget::new("lease-a", "sandbox-a").expect("target");
    let snapshot = broker
        .accessibility_snapshot(&owner, &session_id, &lease, &CancellationToken::new())
        .expect("snapshot");
    let element = find(snapshot.root(), "textbox", "Password")
        .and_then(SnapshotNode::element_id)
        .expect("element")
        .clone();
    let error = broker
        .autofill(
            &owner,
            &session_id,
            &lease,
            &element,
            AutofillField::Password,
            &tahiti_browser::AutofillAuthorityRef::new(REQUEST, CONNECTION, GRANT).expect("refs"),
            &CancellationToken::new(),
        )
        .expect_err("no autofill authority");
    assert_eq!(error.code(), BrowserErrorCode::AutofillUnavailable);
}

#[test]
fn autofill_schema_rejects_secrets_and_malformed_references() {
    let session = format!("bsess_{}", "a".repeat(32));
    let element = format!("bel_{}", "b".repeat(32));
    let base = json!({
        "operation": "autofill",
        "session_id": session,
        "lease_id": "lease-a",
        "sandbox_id": "sandbox-a",
        "element_id": element,
        "field": "password",
        "request_id": REQUEST,
        "credential_id": CONNECTION,
        "grant_id": GRANT,
    });
    assert!(BrowserRequest::from_json(base.to_string().as_bytes()).is_ok());
    for (field, value) in [
        ("password", json!(PASSWORD)),
        ("secret", json!("x")),
        ("value", json!("x")),
        ("origin", json!(LOGIN_ORIGIN)),
        ("tenant", json!("tenant-b")),
    ] {
        let mut request = base.clone();
        request[field] = value;
        let error = BrowserRequest::from_json(request.to_string().as_bytes()).expect_err(field);
        assert_eq!(error.code(), BrowserErrorCode::InvalidRequest);
    }
    for (field, value) in [
        ("field", "credit_card"),
        ("request_id", "req_short"),
        ("credential_id", "conn_../../etc"),
        ("grant_id", "grant_ZZZZ"),
    ] {
        let mut request = base.clone();
        request[field] = json!(value);
        assert!(
            BrowserRequest::from_json(request.to_string().as_bytes()).is_err(),
            "{field}={value}"
        );
    }
    assert!(login_secret("user\0name", PASSWORD, NOW_MS + 1).is_err());
    assert!(login_secret(USERNAME, &"p".repeat(1_100), NOW_MS + 1).is_err());
    assert!(login_secret(USERNAME, "", NOW_MS + 1).is_err());
}

#[test]
fn a_takeover_between_approval_and_fill_cancels_the_fill() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Password, 1, NOW_MS + 60_000);
    let broker = Arc::downgrade(&fixture.broker);
    let session = fixture.session_id.clone();
    *fixture.resolver.on_resolve.lock().expect("hook") = Some(Box::new(move || {
        let operator = IdentityBinding::new(OPERATOR, "tenant-a", "workspace-a", "operator")
            .expect("identity")
            .bind_verified_credential(u64::MAX / 2)
            .expect("credential");
        broker
            .upgrade()
            .expect("broker")
            .take_control(&operator, &session, &CancellationToken::new())
            .expect("user takes over mid-fill");
    }));
    let password_field = fixture.element("textbox", "Password");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("control moved to a user");
    assert_eq!(error.code(), BrowserErrorCode::AutofillDenied);
    assert_eq!(
        fixture.fills(),
        Vec::<FakeAction>::new(),
        "the secret is never set after the agent lost control"
    );
}

#[test]
fn autofill_is_refused_while_a_user_holds_control() {
    let fixture = fixture();
    fixture.approve(GRANT, AutofillField::Password, 1, NOW_MS + 60_000);
    let password_field = fixture.element("textbox", "Password");
    let operator = IdentityBinding::new(OPERATOR, "tenant-a", "workspace-a", "operator")
        .expect("identity")
        .bind_verified_credential(u64::MAX / 2)
        .expect("credential");
    fixture
        .broker
        .take_control(&operator, &fixture.session_id, &CancellationToken::new())
        .expect("take control");
    let error = fixture
        .autofill(&password_field, "password", GRANT)
        .expect_err("agent is paused");
    assert_eq!(error.code(), BrowserErrorCode::ControlHeldByUser);
    assert_eq!(
        fixture.resolver.calls.load(Ordering::Acquire),
        0,
        "no secret was resolved"
    );
}
