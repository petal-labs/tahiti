use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    AccessibilitySnapshot, BrowserAuditDecision, BrowserBroker, BrowserElementId, BrowserErrorCode,
    BrowserLimits, BrowserProfileKeyReference, BrowserRequest, BrowserResponse, BrowserRetrySafety,
    BrowserSessionId, FakeBrowserLauncher, LocalBrowserProfileStore, MAX_SNAPSHOT_DEPTH,
    MAX_SNAPSHOT_NAME_BYTES, MAX_SNAPSHOT_NODES, MemoryBrowserAuditSink,
    MemoryBrowserProfileKeyProvider, SnapshotNode,
};
use tahiti_driver::{
    CancellationToken, ReconcileDriver, ReconcileFuture, ReconcileObservation, ReconcileTarget,
};
use tahiti_manager::{
    Clock, FakeClock, LeaseManager, LeaseRequest, LeaseTarget, ManagerError,
    MemoryLifecycleAuditSink, MemoryStateStore, ReconcileStatus,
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

const NOW_MS: u64 = 100_000;
const LEASE_MS: u64 = 120_000;
const TTL_MS: u64 = 30_000;

const SECRETS: [&str; 7] = [
    "hunter2-super-secret-value",
    "sk-live-4f3c2a1b9e8d7c6b5a4f3e2d1c0b9a8f",
    "AbCdEf0123456789AbCdEf0123456789",
    "ghp_0123456789abcdefABCDEF0123456789abcd",
    "csrf-9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "user@example.test",
    "resettoken0123456789abcdef0123",
];

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-snapshot-test-{}-{}",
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

fn identity(workspace: &str, run: &str) -> AuthorizationContext {
    IdentityBinding::new(
        &format!("spiffe://tahiti.test/workload/{workspace}/{run}"),
        "tenant-a",
        workspace,
        run,
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn ax(id: u32, role: &str, name: &str, children: &[u32], properties: &[(&str, Value)]) -> Value {
    json!({
        "nodeId": id.to_string(),
        "ignored": false,
        "role": {"type": "role", "value": role},
        "name": {"type": "computedString", "value": name},
        "properties": properties
            .iter()
            .map(|(name, value)| json!({"name": name, "value": {"type": "boolean", "value": value}}))
            .collect::<Vec<_>>(),
        "childIds": children.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "backendDOMNodeId": id,
    })
}

fn with(mut node: Value, field: &str, value: Value) -> Value {
    node[field] = value;
    node
}

fn ignored(id: u32, children: &[u32]) -> Value {
    with(ax(id, "generic", "", children, &[]), "ignored", json!(true))
}

fn input(id: u32, name: &str, value: &str, inner: u32, text: u32) -> [Value; 3] {
    [
        with(
            ax(
                id,
                "textbox",
                name,
                &[inner],
                &[("focusable", json!(true)), ("editable", json!("plaintext"))],
            ),
            "value",
            json!({"type": "string", "value": value}),
        ),
        ax(inner, "generic", "", &[text], &[]),
        ax(text, "StaticText", value, &[], &[]),
    ]
}

/// Deterministic accessibility tree for the sign-in fixture page, in the
/// shape Chromium's `Accessibility.getFullAXTree` returns.
fn fixture_page() -> Value {
    let mut nodes = vec![
        ax(
            1,
            "RootWebArea",
            "Tahiti fixture",
            &[2],
            &[("focusable", json!(true))],
        ),
        ignored(2, &[3]),
        ax(3, "main", "", &[4, 5, 12, 13, 14, 15], &[]),
        ax(4, "heading", "Sign in", &[41], &[]),
        ax(41, "StaticText", "Sign in", &[411], &[]),
        ax(411, "InlineTextBox", "Sign in", &[], &[]),
        ax(5, "form", "Login", &[6, 8, 10, 11], &[]),
        ax(
            11,
            "button",
            "Sign in",
            &[111],
            &[("focusable", json!(true))],
        ),
        ax(111, "StaticText", "Sign in", &[], &[]),
        ax(12, "paragraph", "", &[121], &[]),
        ax(
            121,
            "StaticText",
            "Session cookie: sid=AbCdEf0123456789AbCdEf0123456789",
            &[],
            &[],
        ),
        ignored(13, &[131]),
        with(
            ax(
                131,
                "StaticText",
                "ghp_0123456789abcdefABCDEF0123456789abcd",
                &[],
                &[],
            ),
            "ignored",
            json!(true),
        ),
        ax(
            14,
            "link",
            "Forgot password",
            &[141],
            &[("focusable", json!(true))],
        ),
        ax(141, "StaticText", "Forgot password", &[], &[]),
        ax(15, "generic", "", &[151], &[("hidden", json!(true))]),
        ax(
            151,
            "StaticText",
            "csrf-9f8e7d6c5b4a39281706f5e4d3c2b1a0",
            &[],
            &[],
        ),
    ];
    nodes[13]["properties"] = json!([{
        "name": "url",
        "value": {"type": "string", "value": "https://example.test/reset?token=resettoken0123456789abcdef0123"}
    }]);
    nodes.extend(input(6, "Email", "user@example.test", 61, 611));
    nodes.extend(input(8, "Password", "hunter2-super-secret-value", 81, 811));
    nodes.extend(input(
        10,
        "API token",
        "sk-live-4f3c2a1b9e8d7c6b5a4f3e2d1c0b9a8f",
        101,
        1011,
    ));
    Value::Array(nodes)
}

struct FailingClock;

impl Clock for FailingClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        Err(LeaseRequest::new("", "sandbox", 1).expect_err("invalid request"))
    }
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    FakeClock,
>;

struct Fixture {
    broker: Broker,
    launcher: FakeBrowserLauncher,
    clock: FakeClock,
    leases: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    audit: Arc<MemoryBrowserAuditSink>,
    owner: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    _directory: TestDirectory,
}

fn keys() -> MemoryBrowserProfileKeyProvider {
    MemoryBrowserProfileKeyProvider::try_new([(
        ("tenant-a", "workspace-a"),
        BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
    )])
    .expect("keys")
}

fn fixture_with(limits: BrowserLimits, tree: Value) -> Fixture {
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases = Arc::new(
        LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("lease manager"),
    );
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(tree);
    let audit = Arc::new(MemoryBrowserAuditSink::new());
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        keys(),
        clock.clone(),
        audit.clone(),
        leases.clone(),
        limits,
    );
    let owner = identity("workspace-a", "run-a");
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
        clock,
        leases,
        audit,
        owner,
        session_id,
        lease: LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
        _directory: directory,
    }
}

fn fixture() -> Fixture {
    fixture_with(
        BrowserLimits::default()
            .with_snapshot_ttl_ms(TTL_MS)
            .expect("ttl"),
        fixture_page(),
    )
}

impl Fixture {
    fn snapshot(&self) -> Result<AccessibilitySnapshot, tahiti_browser::BrowserError> {
        self.broker.accessibility_snapshot(
            &self.owner,
            &self.session_id,
            &self.lease,
            &CancellationToken::new(),
        )
    }

    fn resolve(
        &self,
        lease: &LeaseTarget,
        element: &BrowserElementId,
    ) -> Result<tahiti_browser::ResolvedElement, tahiti_browser::BrowserError> {
        self.broker.resolve_element(
            &self.owner,
            &self.session_id,
            lease,
            element,
            &CancellationToken::new(),
        )
    }
}

fn outline(node: &SnapshotNode, depth: usize, lines: &mut Vec<String>) {
    lines.push(format!(
        "{}{} {:?}{}",
        "  ".repeat(depth),
        node.role(),
        node.name(),
        if node.has_value() { " [value]" } else { "" }
    ));
    for child in node.children() {
        outline(child, depth + 1, lines);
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

fn max_depth(node: &SnapshotNode) -> usize {
    1 + node.children().iter().map(max_depth).max().unwrap_or(0)
}

#[test]
fn fixture_page_exposes_expected_roles_names_and_hierarchy() {
    let fixture = fixture();
    let snapshot = fixture.snapshot().expect("snapshot");
    let mut lines = Vec::new();
    outline(snapshot.root(), 0, &mut lines);
    assert_eq!(
        lines,
        [
            r#"RootWebArea "Tahiti fixture""#,
            r#"  main """#,
            r#"    heading "Sign in""#,
            r#"      StaticText "Sign in""#,
            r#"    form "Login""#,
            r#"      textbox "Email" [value]"#,
            r#"      textbox "Password" [value]"#,
            r#"      textbox "API token" [value]"#,
            r#"      button "Sign in""#,
            r#"        StaticText "Sign in""#,
            r#"    paragraph """#,
            r#"      StaticText "Session cookie: [redacted]""#,
            r#"    link "Forgot password""#,
            r#"      StaticText "Forgot password""#,
        ]
    );
    assert_eq!(snapshot.node_count(), lines.len());
    assert!(!snapshot.truncated());
    assert_eq!(snapshot.generation(), 1);
    assert_eq!(snapshot.expires_at_unix_ms(), NOW_MS + TTL_MS);

    let button = find(snapshot.root(), "button", "Sign in").expect("button");
    assert!(button.states().contains(&"focusable"));
    assert!(button.element_id().is_some());
    let email = find(snapshot.root(), "textbox", "Email").expect("email");
    assert!(email.states().contains(&"editable"));

    let events = fixture.audit.events().expect("events");
    assert_eq!(
        events
            .last()
            .map(tahiti_browser::BrowserAuditEvent::decision),
        Some(BrowserAuditDecision::SnapshotAuthorized)
    );
}

#[test]
fn passwords_tokens_cookies_hidden_fields_and_urls_never_appear() {
    let fixture = fixture();
    let request = BrowserRequest::from_json(
        format!(
            r#"{{"operation":"accessibility_snapshot","session_id":"{}","lease_id":"lease-a","sandbox_id":"sandbox-a"}}"#,
            fixture.session_id.as_str()
        )
        .as_bytes(),
    )
    .expect("typed request");
    let response = fixture
        .broker
        .handle(&fixture.owner, &request, &CancellationToken::new())
        .expect("snapshot response");
    assert!(matches!(
        response,
        BrowserResponse::AccessibilitySnapshot { .. }
    ));
    let rendered = serde_json::to_string(&response).expect("serialize");
    for secret in SECRETS {
        assert!(!rendered.contains(secret), "snapshot leaked {secret}");
    }
    for forbidden in [
        "https://",
        "token=",
        "backendDOMNodeId",
        "nodeId",
        "\"value\"",
        "url",
        "doc-",
        "lease-a",
        "bprof_",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "snapshot exposed {forbidden}"
        );
    }
    let value: Value = serde_json::from_str(&rendered).expect("json");
    assert_eq!(value["result"], "accessibility_snapshot");
    let snapshot = value["snapshot"].as_object().expect("snapshot object");
    let mut keys: Vec<&str> = snapshot.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "expires_at_unix_ms",
            "generation",
            "node_count",
            "root",
            "truncated"
        ]
    );
    let mut node_keys: Vec<&str> = value["snapshot"]["root"]
        .as_object()
        .expect("root")
        .keys()
        .map(String::as_str)
        .collect();
    node_keys.sort_unstable();
    assert_eq!(
        node_keys,
        [
            "children",
            "element_id",
            "has_value",
            "name",
            "role",
            "states"
        ]
    );
    assert_eq!(
        format!("{response:?}"),
        "BrowserResponse { result: accessibility_snapshot }"
    );
}

#[test]
fn secret_shaped_text_and_control_characters_are_redacted() {
    let tree = json!([
        ax(1, "RootWebArea", "Root", &[2, 3, 4, 5, 6], &[]),
        ax(
            2,
            "StaticText",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            &[],
            &[]
        ),
        ax(3, "StaticText", "key AKIAABCDEFGHIJKLMNOP here", &[], &[]),
        ax(
            4,
            "StaticText",
            "slack xoxb-123456789012-abcdefABCDEF",
            &[],
            &[]
        ),
        ax(
            5,
            "StaticText",
            "evil\u{202e}txt.exe\u{0007}\u{200b} name",
            &[],
            &[]
        ),
        ax(6, "button", "Pay $25.00 now", &[], &[]),
    ]);
    let fixture = fixture_with(BrowserLimits::default(), tree);
    let snapshot = fixture.snapshot().expect("snapshot");
    let names: Vec<&str> = snapshot
        .root()
        .children()
        .iter()
        .map(SnapshotNode::name)
        .collect();
    assert_eq!(
        names,
        [
            "Bearer [redacted]",
            "key [redacted] here",
            "slack [redacted]",
            "eviltxt.exe name",
            "Pay $25.00 now",
        ]
    );
}

#[test]
fn element_ids_resolve_until_ttl_then_expire() {
    let fixture = fixture();
    let snapshot = fixture.snapshot().expect("snapshot");
    let button = find(snapshot.root(), "button", "Sign in")
        .and_then(SnapshotNode::element_id)
        .expect("button id")
        .clone();
    assert!(button.as_str().starts_with("bel_") && button.as_str().len() == 36);
    assert_eq!(format!("{button:?}"), "BrowserElementId { redacted: true }");

    let resolved = fixture.resolve(&fixture.lease, &button).expect("resolve");
    assert_eq!(resolved.role(), "button");

    fixture.clock.set(NOW_MS + TTL_MS);
    let error = fixture
        .resolve(&fixture.lease, &button)
        .expect_err("expired element");
    assert_eq!(error.code(), BrowserErrorCode::ElementExpired);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
    assert_eq!(
        fixture
            .audit
            .events()
            .expect("events")
            .last()
            .map(tahiti_browser::BrowserAuditEvent::decision),
        Some(BrowserAuditDecision::Denied)
    );
}

#[test]
fn element_ids_cannot_cross_snapshots_or_page_changes() {
    let fixture = fixture();
    let first = fixture.snapshot().expect("first snapshot");
    let old = find(first.root(), "button", "Sign in")
        .and_then(SnapshotNode::element_id)
        .expect("old id")
        .clone();

    let second = fixture.snapshot().expect("second snapshot");
    assert_eq!(second.generation(), 2);
    let current = find(second.root(), "button", "Sign in")
        .and_then(SnapshotNode::element_id)
        .expect("new id")
        .clone();
    assert_ne!(old, current, "IDs are never reused across snapshots");
    assert_eq!(
        fixture
            .resolve(&fixture.lease, &old)
            .expect_err("superseded snapshot")
            .code(),
        BrowserErrorCode::ElementExpired
    );
    fixture
        .resolve(&fixture.lease, &current)
        .expect("current generation resolves");

    fixture.launcher.change_document("doc-navigated");
    assert_eq!(
        fixture
            .resolve(&fixture.lease, &current)
            .expect_err("page changed")
            .code(),
        BrowserErrorCode::ElementExpired
    );

    let unknown = BrowserElementId::try_from(format!("bel_{}", "0".repeat(32))).expect("format");
    assert_eq!(
        fixture
            .resolve(&fixture.lease, &unknown)
            .expect_err("unknown element")
            .code(),
        BrowserErrorCode::ElementExpired
    );
    for invalid in [
        "bel_",
        "bel_../x",
        "bsess_0123456789abcdef0123456789abcdef",
        "",
    ] {
        assert!(BrowserElementId::try_from(invalid.to_owned()).is_err());
    }
}

#[test]
fn element_ids_cannot_cross_lease_changes() {
    let fixture = fixture();
    let snapshot = fixture.snapshot().expect("snapshot");
    let button = find(snapshot.root(), "button", "Sign in")
        .and_then(SnapshotNode::element_id)
        .expect("button id")
        .clone();

    fixture
        .leases
        .release(&fixture.owner, &fixture.lease)
        .expect("release lease");
    let error = fixture
        .resolve(&fixture.lease, &button)
        .expect_err("released lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);

    // The released sandbox must be reconciled before its ID can be leased again.
    let reconciled = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(fixture.leases.reconcile_once(
            &AbsentSandbox,
            &MemoryLifecycleAuditSink::new(),
            &CancellationToken::new(),
        ))
        .expect("reconcile released sandbox");
    assert_eq!(reconciled.status(), ReconcileStatus::AlreadyAbsent);
    fixture
        .leases
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-b", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("replacement lease");
    let replacement = LeaseTarget::new("lease-b", "sandbox-a").expect("target");
    assert_eq!(
        fixture
            .resolve(&replacement, &button)
            .expect_err("element bound to prior lease")
            .code(),
        BrowserErrorCode::ElementExpired
    );

    let error = fixture
        .snapshot()
        .expect_err("snapshot with released lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);
    let foreign = LeaseTarget::new("lease-other", "sandbox-other").expect("target");
    let error = fixture
        .broker
        .accessibility_snapshot(
            &fixture.owner,
            &fixture.session_id,
            &foreign,
            &CancellationToken::new(),
        )
        .expect_err("unknown lease");
    assert_eq!(error.code(), BrowserErrorCode::LeaseInvalid);
}

#[test]
fn element_expiry_is_capped_by_lease_expiry() {
    let fixture = fixture_with(
        BrowserLimits::default()
            .with_snapshot_ttl_ms(300_000)
            .expect("ttl"),
        fixture_page(),
    );
    let snapshot = fixture.snapshot().expect("snapshot");
    assert_eq!(snapshot.expires_at_unix_ms(), NOW_MS + LEASE_MS);
    assert!(BrowserLimits::default().with_snapshot_ttl_ms(0).is_err());
    assert!(BrowserLimits::default().with_snapshot_ttl_ms(999).is_err());
    assert!(
        BrowserLimits::default()
            .with_snapshot_ttl_ms(300_001)
            .is_err()
    );
}

#[test]
fn sessions_of_other_runs_cannot_snapshot_or_resolve() {
    let fixture = fixture();
    let snapshot = fixture.snapshot().expect("snapshot");
    let button = find(snapshot.root(), "button", "Sign in")
        .and_then(SnapshotNode::element_id)
        .expect("button id")
        .clone();
    let intruder = identity("workspace-a", "run-other");
    let error = fixture
        .broker
        .accessibility_snapshot(
            &intruder,
            &fixture.session_id,
            &fixture.lease,
            &CancellationToken::new(),
        )
        .expect_err("foreign snapshot");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);
    let error = fixture
        .broker
        .resolve_element(
            &intruder,
            &fixture.session_id,
            &fixture.lease,
            &button,
            &CancellationToken::new(),
        )
        .expect_err("foreign resolve");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);
}

#[test]
fn snapshot_depth_and_node_limits_bound_output() {
    let mut deep = vec![ax(1, "RootWebArea", "Root", &[2], &[])];
    for id in 2..5_000_u32 {
        deep.push(ax(id, "group", "level", &[id + 1], &[]));
    }
    deep.push(ax(5_000, "button", "bottom", &[], &[]));
    let fixture = fixture_with(BrowserLimits::default(), Value::Array(deep));
    let snapshot = fixture.snapshot().expect("deep snapshot");
    assert!(snapshot.truncated());
    assert_eq!(max_depth(snapshot.root()), MAX_SNAPSHOT_DEPTH);
    assert!(find(snapshot.root(), "button", "bottom").is_none());

    let children: Vec<u32> = (2..15_002).collect();
    let mut wide = vec![ax(1, "RootWebArea", "Root", &children, &[])];
    wide.extend(
        children
            .iter()
            .map(|id| ax(*id, "StaticText", "item", &[], &[])),
    );
    let fixture = fixture_with(BrowserLimits::default(), Value::Array(wide));
    let snapshot = fixture.snapshot().expect("wide snapshot");
    assert!(snapshot.truncated());
    assert_eq!(snapshot.node_count(), MAX_SNAPSHOT_NODES);
    assert_eq!(snapshot.root().children().len(), MAX_SNAPSHOT_NODES - 1);
    let rendered = serde_json::to_vec(&snapshot).expect("serialize");
    assert!(rendered.len() < 512 * 1024, "bounded response size");

    let long = format!("{}é{}", "a".repeat(255), "b".repeat(1024 * 1024));
    let fixture = fixture_with(
        BrowserLimits::default(),
        json!([ax(1, "RootWebArea", &long, &[], &[])]),
    );
    let snapshot = fixture.snapshot().expect("long-name snapshot");
    assert!(snapshot.root().name().len() <= MAX_SNAPSHOT_NAME_BYTES);
    assert!(snapshot.root().name().starts_with("aaaa"));
}

#[test]
fn malicious_trees_cannot_exhaust_or_confuse_the_broker() {
    let too_many: Vec<Value> = (1..=20_001_u32)
        .map(|id| ax(id, "StaticText", "x", &[], &[]))
        .collect();
    let fixture = fixture_with(BrowserLimits::default(), Value::Array(too_many));
    let error = fixture.snapshot().expect_err("oversized input");
    assert_eq!(error.code(), BrowserErrorCode::SnapshotTooLarge);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);

    let cycle = json!([
        ax(1, "RootWebArea", "Root", &[2], &[]),
        ax(2, "group", "a", &[3], &[]),
        ax(3, "group", "b", &[2, 1], &[]),
    ]);
    let fixture = fixture_with(BrowserLimits::default(), cycle);
    let snapshot = fixture.snapshot().expect("cycle terminates");
    assert_eq!(snapshot.node_count(), 3);

    let shared_child = json!([
        ax(1, "RootWebArea", "Root", &[2, 3], &[]),
        ax(2, "group", "a", &[4], &[]),
        ax(3, "group", "b", &[4], &[]),
        ax(4, "button", "shared", &[], &[]),
    ]);
    let fixture = fixture_with(BrowserLimits::default(), shared_child);
    assert_eq!(fixture.snapshot().expect("dag").node_count(), 4);

    for malformed in [
        json!({"nodes": []}),
        json!([]),
        json!([
            ax(1, "RootWebArea", "Root", &[], &[]),
            ax(1, "button", "dup", &[], &[])
        ]),
        json!([{"nodeId": 7}]),
        json!([
            ax(1, "RootWebArea", "Root", &[2], &[]),
            with(
                ax(2, "button", "x", &[], &[]),
                "childIds",
                json!("not-a-list")
            )
        ]),
    ] {
        let fixture = fixture_with(BrowserLimits::default(), malformed);
        let error = fixture.snapshot().expect_err("malformed tree");
        assert_eq!(error.code(), BrowserErrorCode::BrowserUnavailable);
    }

    let weird_roles = json!([
        ax(1, "RootWebArea", "Root", &[2, 3], &[]),
        ax(2, "<script>alert(1)</script>", "x", &[], &[]),
        ax(3, &"r".repeat(200), "y", &[], &[]),
    ]);
    let fixture = fixture_with(BrowserLimits::default(), weird_roles);
    let snapshot = fixture.snapshot().expect("snapshot");
    let roles: Vec<&str> = snapshot
        .root()
        .children()
        .iter()
        .map(SnapshotNode::role)
        .collect();
    assert_eq!(roles, ["generic", "generic"]);
}

#[test]
fn dependency_failures_and_cancellation_deny_snapshots() {
    let fixture = fixture();
    fixture.audit.fail();
    assert_eq!(
        fixture.snapshot().expect_err("audit outage").code(),
        BrowserErrorCode::AuditUnavailable
    );
    fixture.audit.recover();

    fixture.launcher.fail_snapshots();
    let error = fixture.snapshot().expect_err("browser failure");
    assert_eq!(error.code(), BrowserErrorCode::BrowserUnavailable);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    fixture.launcher.recover();

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .broker
        .accessibility_snapshot(
            &fixture.owner,
            &fixture.session_id,
            &fixture.lease,
            &cancelled,
        )
        .expect_err("cancelled");
    assert_eq!(error.code(), BrowserErrorCode::Cancelled);

    let directory = TestDirectory::new();
    let broker = BrowserBroker::new(
        FakeBrowserLauncher::new(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        keys(),
        FakeClock::new(NOW_MS),
        Arc::new(MemoryBrowserAuditSink::new()),
        Arc::new(LeaseManager::open(MemoryStateStore::new(), FailingClock).expect("manager")),
        BrowserLimits::default(),
    );
    let owner = identity("workspace-a", "run-a");
    let (session_id, _page) = broker
        .start_blank_page(&owner, &CancellationToken::new())
        .expect("start");
    let error = broker
        .accessibility_snapshot(
            &owner,
            &session_id,
            &LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
            &CancellationToken::new(),
        )
        .expect_err("lease manager outage");
    assert_eq!(error.code(), BrowserErrorCode::LeaseUnavailable);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
}

#[test]
fn snapshot_request_schema_is_strict() {
    let session = format!("bsess_{}", "a".repeat(32));
    for raw in [
        format!(r#"{{"operation":"accessibility_snapshot","session_id":"{session}"}}"#),
        format!(
            r#"{{"operation":"accessibility_snapshot","session_id":"{session}","lease_id":"lease-a","sandbox_id":"sandbox-a","include_values":true}}"#
        ),
        format!(
            r#"{{"operation":"accessibility_snapshot","session_id":"{session}","lease_id":"../lease","sandbox_id":"sandbox-a"}}"#
        ),
        format!(
            r#"{{"operation":"accessibility_snapshot","session_id":"{session}","lease_id":"","sandbox_id":"sandbox-a"}}"#
        ),
    ] {
        let error = BrowserRequest::from_json(raw.as_bytes()).expect_err("rejected");
        assert_eq!(error.code(), BrowserErrorCode::InvalidRequest);
    }
}
