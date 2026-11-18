use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    BrowserAuditDecision, BrowserBroker, BrowserControlId, BrowserEgressProvider,
    BrowserEgressRoute, BrowserElementId, BrowserError, BrowserErrorCode, BrowserLimits,
    BrowserProfileKeyReference, BrowserRequest, BrowserResponse, BrowserRetrySafety,
    BrowserSessionId, EgressRouteError, FakeAction, FakeBrowserLauncher, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider, SnapshotNode, TakeoverPolicy,
};
use tahiti_driver::CancellationToken;
use tahiti_guest_channel::{GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;
const CONTROL_MS: u64 = 60_000;
const ALICE: &str = "spiffe://tahiti.test/user/alice";
const BOB: &str = "spiffe://tahiti.test/user/bob";
const MALLORY: &str = "spiffe://tahiti.test/user/mallory";

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-takeover-test-{}-{}",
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

fn agent() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/agent",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX / 2)
    .expect("credential")
}

fn user(principal: &str, tenant: &str, workspace: &str, expires: u64) -> AuthorizationContext {
    let name = principal.rsplit('/').next().expect("name");
    IdentityBinding::new(principal, tenant, workspace, &format!("operator-{name}"))
        .expect("identity")
        .bind_verified_credential(expires)
        .expect("credential")
}

fn alice() -> AuthorizationContext {
    user(ALICE, "tenant-a", "workspace-a", u64::MAX / 2)
}

fn tree() -> Value {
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
        node(1, "RootWebArea", "Checkout", &[2, 3]),
        node(2, "button", "Pay", &[]),
        node(3, "textbox", "Note", &[]),
    ])
}

/// Issues real lease-bound egress identities; the fake browser never dials.
struct TestEgress {
    manager: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    issuer: GuestCredentialIssuer<FakeClock>,
}

impl BrowserEgressProvider for TestEgress {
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
        let (bundle, _credential) = issued.into_parts();
        let identity = bundle.egress_identity().ok_or(EgressRouteError)?;
        BrowserEgressRoute::new(
            "127.0.0.1:1".parse().expect("address"),
            identity,
            u64::MAX / 4,
        )
    }
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    FakeClock,
>;

struct Fixture {
    broker: Arc<Broker>,
    launcher: FakeBrowserLauncher,
    clock: FakeClock,
    audit: Arc<MemoryBrowserAuditSink>,
    agent: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    _directory: TestDirectory,
}

fn fixture() -> Fixture {
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(tree());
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
        BrowserLimits::default()
            .with_control_ttl_ms(CONTROL_MS)
            .expect("control ttl"),
    )
    .with_egress(Arc::new(TestEgress {
        manager: leases.clone(),
        issuer: GuestCredentialIssuer::new(clock.clone()).expect("issuer"),
    }))
    .with_takeover(
        TakeoverPolicy::try_new([
            (ALICE, "tenant-a", "workspace-a"),
            (BOB, "tenant-a", "workspace-a"),
            (MALLORY, "tenant-a", "workspace-other"),
        ])
        .expect("policy"),
    );
    let agent = agent();
    leases
        .acquire(
            &agent,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let (session_id, _page) = broker
        .start_blank_page(&agent, &CancellationToken::new())
        .expect("start");
    Fixture {
        broker: Arc::new(broker),
        launcher,
        clock,
        audit,
        agent,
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

fn element_in(
    snapshot: &tahiti_browser::AccessibilitySnapshot,
    role: &str,
    name: &str,
) -> BrowserElementId {
    find(snapshot.root(), role, name)
        .and_then(SnapshotNode::element_id)
        .expect("element")
        .clone()
}

impl Fixture {
    fn send(
        &self,
        who: &AuthorizationContext,
        request: &Value,
    ) -> Result<BrowserResponse, BrowserError> {
        self.broker.handle(
            who,
            &BrowserRequest::from_json(request.to_string().as_bytes()).expect("typed request"),
            &CancellationToken::new(),
        )
    }

    fn agent_op(&self, operation: &str, extra: &Value) -> Result<BrowserResponse, BrowserError> {
        let mut request = json!({
            "operation": operation,
            "session_id": self.session_id.as_str(),
            "lease_id": "lease-a",
            "sandbox_id": "sandbox-a",
        });
        for (key, value) in extra.as_object().expect("object") {
            request[key] = value.clone();
        }
        self.send(&self.agent, &request)
    }

    fn agent_snapshot(&self) -> Result<tahiti_browser::AccessibilitySnapshot, BrowserError> {
        self.broker.accessibility_snapshot(
            &self.agent,
            &self.session_id,
            &self.lease,
            &CancellationToken::new(),
        )
    }

    fn take(
        &self,
        who: &AuthorizationContext,
    ) -> Result<(BrowserControlId, tahiti_browser::AccessibilitySnapshot, u64), BrowserError> {
        match self.send(
            who,
            &json!({"operation": "take_control", "session_id": self.session_id.as_str()}),
        )? {
            BrowserResponse::ControlTaken {
                control_id,
                expires_at_unix_ms,
                snapshot,
            } => Ok((control_id, snapshot, expires_at_unix_ms)),
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn user_op(
        &self,
        who: &AuthorizationContext,
        control: &BrowserControlId,
        action: &Value,
    ) -> Result<BrowserResponse, BrowserError> {
        self.send(
            who,
            &json!({
                "operation": "user_action",
                "session_id": self.session_id.as_str(),
                "control_id": control.as_str(),
                "action": action,
            }),
        )
    }

    fn control(
        &self,
        who: &AuthorizationContext,
        operation: &str,
        control: &BrowserControlId,
    ) -> Result<BrowserResponse, BrowserError> {
        self.send(
            who,
            &json!({
                "operation": operation,
                "session_id": self.session_id.as_str(),
                "control_id": control.as_str(),
            }),
        )
    }

    fn decisions(&self) -> Vec<(BrowserAuditDecision, String)> {
        self.audit
            .events()
            .expect("events")
            .iter()
            .map(|event| (event.decision(), event.run().to_owned()))
            .collect()
    }
}

/// Every agent operation is refused while a user holds control.
fn assert_agent_paused(fixture: &Fixture, agent_pay: &BrowserElementId) {
    for (operation, extra) in [
        ("click", json!({"element_id": agent_pay.as_str()})),
        ("navigate", json!({"url": "https://forms.example.com/"})),
        ("accessibility_snapshot", json!({})),
        (
            "type_text",
            json!({"element_id": agent_pay.as_str(), "text": "x"}),
        ),
    ] {
        let error = fixture
            .agent_op(operation, &extra)
            .expect_err("agent is paused");
        assert_eq!(
            error.code(),
            BrowserErrorCode::ControlHeldByUser,
            "{operation}"
        );
        assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    }
    for request in [
        json!({"operation": "page_metadata", "session_id": fixture.session_id.as_str()}),
        json!({"operation": "stop_session", "session_id": fixture.session_id.as_str()}),
    ] {
        let error = fixture
            .send(&fixture.agent, &request)
            .expect_err("agent is paused");
        assert_eq!(error.code(), BrowserErrorCode::ControlHeldByUser);
    }
}

#[test]
fn user_takeover_pauses_the_agent_and_returns_a_fresh_snapshot() {
    let fixture = fixture();
    let before = fixture.agent_snapshot().expect("agent snapshot");
    let agent_pay = element_in(&before, "button", "Pay");

    let (control, snapshot, expires) = fixture.take(&alice()).expect("take control");
    assert!(control.as_str().starts_with("bctl_"));
    assert_eq!(expires, NOW_MS + CONTROL_MS);
    let user_pay = element_in(&snapshot, "button", "Pay");
    assert_ne!(user_pay, agent_pay, "the user gets a fresh snapshot");

    assert_agent_paused(&fixture, &agent_pay);

    let response = fixture
        .user_op(
            &alice(),
            &control,
            &json!({"kind": "click", "element_id": user_pay.as_str()}),
        )
        .expect("user clicks");
    assert!(matches!(response, BrowserResponse::ActionCompleted { .. }));
    let response = fixture
        .user_op(&alice(), &control, &json!({"kind": "snapshot"}))
        .expect("user snapshot");
    let BrowserResponse::AccessibilitySnapshot {
        snapshot: refreshed,
    } = response
    else {
        panic!("snapshot expected");
    };
    let user_note = element_in(&refreshed, "textbox", "Note");
    fixture
        .user_op(
            &alice(),
            &control,
            &json!({"kind": "type_text", "element_id": user_note.as_str(), "text": "gift wrap"}),
        )
        .expect("user types");
    assert_eq!(
        fixture.launcher.actions(),
        [
            FakeAction::Click(2),
            FakeAction::Type(3, "gift wrap".to_owned())
        ]
    );

    fixture
        .control(&alice(), "release_control", &control)
        .expect("release");
    let error = fixture
        .agent_op("click", &json!({"element_id": agent_pay.as_str()}))
        .expect_err("pre-takeover id");
    assert_eq!(error.code(), BrowserErrorCode::ElementExpired);
    let error = fixture
        .user_op(
            &alice(),
            &control,
            &json!({"kind": "click", "element_id": user_pay.as_str()}),
        )
        .expect_err("released control");
    assert_eq!(error.code(), BrowserErrorCode::ControlInvalid);
    let after = fixture.agent_snapshot().expect("agent re-observes");
    fixture
        .agent_op(
            "click",
            &json!({"element_id": element_in(&after, "button", "Pay").as_str()}),
        )
        .expect("agent resumes after refreshing");

    let decisions: Vec<BrowserAuditDecision> = fixture
        .decisions()
        .into_iter()
        .map(|(decision, _run)| decision)
        .collect();
    for expected in [
        BrowserAuditDecision::ControlTaken,
        BrowserAuditDecision::ControlReleased,
    ] {
        assert!(decisions.contains(&expected), "missing {expected:?}");
    }
}

#[test]
fn only_policy_listed_users_of_the_same_workspace_may_take_control() {
    let fixture = fixture();
    let error = fixture
        .take(&user(
            "spiffe://tahiti.test/user/eve",
            "tenant-a",
            "workspace-a",
            u64::MAX / 2,
        ))
        .expect_err("unlisted user");
    assert_eq!(error.code(), BrowserErrorCode::TakeoverDenied);
    let error = fixture
        .take(&user(MALLORY, "tenant-a", "workspace-other", u64::MAX / 2))
        .expect_err("user of another workspace");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);
    let error = fixture
        .take(&user(ALICE, "tenant-b", "workspace-a", u64::MAX / 2))
        .expect_err("same principal bound to another tenant");
    assert_eq!(error.code(), BrowserErrorCode::TakeoverDenied);
    let error = fixture
        .take(&user(ALICE, "tenant-a", "workspace-a", NOW_MS))
        .expect_err("expired user credential");
    assert_eq!(error.code(), BrowserErrorCode::IdentityExpired);
    let error = fixture
        .take(&fixture.agent)
        .expect_err("the agent cannot take over");
    assert_eq!(error.code(), BrowserErrorCode::TakeoverDenied);

    let (control, snapshot, _expires) = fixture.take(&alice()).expect("alice takes control");
    let pay = element_in(&snapshot, "button", "Pay");
    let error = fixture
        .take(&user(BOB, "tenant-a", "workspace-a", u64::MAX / 2))
        .expect_err("held");
    assert_eq!(error.code(), BrowserErrorCode::ControlConflict);
    let error = fixture
        .user_op(
            &user(BOB, "tenant-a", "workspace-a", u64::MAX / 2),
            &control,
            &json!({"kind": "click", "element_id": pay.as_str()}),
        )
        .expect_err("stolen control id");
    assert_eq!(error.code(), BrowserErrorCode::ControlInvalid);
    let forged = BrowserControlId::try_from(format!("bctl_{}", "0".repeat(32))).expect("format");
    let error = fixture
        .user_op(
            &alice(),
            &forged,
            &json!({"kind": "click", "element_id": pay.as_str()}),
        )
        .expect_err("forged control id");
    assert_eq!(error.code(), BrowserErrorCode::ControlInvalid);
    assert!(
        fixture.launcher.actions().is_empty(),
        "no unauthorized action ran"
    );
}

#[test]
fn an_unrenewed_control_lease_expires_back_to_the_agent() {
    let fixture = fixture();
    let (control, snapshot, _expires) = fixture.take(&alice()).expect("take");
    let pay = element_in(&snapshot, "button", "Pay");

    fixture.clock.set(NOW_MS + CONTROL_MS - 1_000);
    let response = fixture
        .control(&alice(), "renew_control", &control)
        .expect("renew before expiry");
    let BrowserResponse::ControlRenewed { expires_at_unix_ms } = response else {
        panic!("renewal expected");
    };
    assert_eq!(expires_at_unix_ms, NOW_MS + 2 * CONTROL_MS - 1_000);
    assert_eq!(
        fixture
            .agent_op("accessibility_snapshot", &json!({}))
            .expect_err("still held")
            .code(),
        BrowserErrorCode::ControlHeldByUser
    );

    // The user's client crashes: no renewal arrives.
    fixture.clock.set(expires_at_unix_ms);
    let error = fixture
        .user_op(
            &alice(),
            &control,
            &json!({"kind": "click", "element_id": pay.as_str()}),
        )
        .expect_err("expired control");
    assert_eq!(error.code(), BrowserErrorCode::ControlInvalid);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
    let error = fixture
        .control(&alice(), "renew_control", &control)
        .expect_err("cannot renew after expiry");
    assert_eq!(error.code(), BrowserErrorCode::ControlInvalid);

    let resumed = fixture
        .agent_snapshot()
        .expect("control reverted to the agent");
    fixture
        .agent_op(
            "click",
            &json!({"element_id": element_in(&resumed, "button", "Pay").as_str()}),
        )
        .expect("agent acts again");
    let expired = fixture
        .decisions()
        .iter()
        .filter(|(decision, _run)| *decision == BrowserAuditDecision::ControlExpired)
        .count();
    assert_eq!(expired, 1, "expiry is audited exactly once");
}

#[test]
fn control_lease_never_outlives_the_users_credential() {
    let fixture = fixture();
    let short = user(ALICE, "tenant-a", "workspace-a", NOW_MS + 5_000);
    let (_control, _snapshot, expires) = fixture.take(&short).expect("take");
    assert_eq!(expires, NOW_MS + 5_000);
    fixture.clock.set(NOW_MS + 5_000);
    fixture
        .agent_snapshot()
        .expect("agent regains control when the credential ends");
}

#[test]
fn concurrent_takeovers_have_exactly_one_winner() {
    let fixture = fixture();
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let broker = fixture.broker.clone();
            let barrier = barrier.clone();
            let session = fixture.session_id.clone();
            let who = if index % 2 == 0 {
                alice()
            } else {
                user(BOB, "tenant-a", "workspace-a", u64::MAX / 2)
            };
            thread::spawn(move || {
                barrier.wait();
                broker.handle(
                    &who,
                    &BrowserRequest::from_json(
                        json!({"operation": "take_control", "session_id": session.as_str()})
                            .to_string()
                            .as_bytes(),
                    )
                    .expect("request"),
                    &CancellationToken::new(),
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread"))
        .collect();
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert!(
        outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .all(|error| error.code() == BrowserErrorCode::ControlConflict)
    );
}

#[test]
fn agent_commands_racing_a_takeover_never_run_under_user_control() {
    let fixture = fixture();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let agent_thread = {
        let broker = fixture.broker.clone();
        let session = fixture.session_id.clone();
        let agent = fixture.agent.clone();
        let lease = fixture.lease.clone();
        let done = done.clone();
        thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                // A fresh snapshot each time, so every click is a real
                // contender rather than a stale id.
                let Ok(snapshot) = broker.accessibility_snapshot(
                    &agent,
                    &session,
                    &lease,
                    &CancellationToken::new(),
                ) else {
                    continue;
                };
                let pay = element_in(&snapshot, "button", "Pay");
                let _outcome = broker.handle(
                    &agent,
                    &BrowserRequest::from_json(
                        json!({
                            "operation": "click",
                            "session_id": session.as_str(),
                            "lease_id": "lease-a",
                            "sandbox_id": "sandbox-a",
                            "element_id": pay.as_str(),
                        })
                        .to_string()
                        .as_bytes(),
                    )
                    .expect("request"),
                    &CancellationToken::new(),
                );
            }
        })
    };
    for _cycle in 0..20 {
        let (control, snapshot, _expires) = fixture.take(&alice()).expect("take");
        fixture
            .user_op(
                &alice(),
                &control,
                &json!({"kind": "click", "element_id": element_in(&snapshot, "button", "Pay").as_str()}),
            )
            .expect("user acts");
        fixture
            .control(&alice(), "release_control", &control)
            .expect("release");
        // Yield so the agent genuinely wins some rounds between takeovers.
        thread::sleep(std::time::Duration::from_millis(2));
    }
    done.store(true, Ordering::Release);
    agent_thread.join().expect("agent thread");

    let decisions = fixture.decisions();
    let agent_clicks = decisions
        .iter()
        .filter(|(decision, run)| {
            *decision == BrowserAuditDecision::ClickAuthorized && run == "run-a"
        })
        .count();
    let agent_paused = decisions
        .iter()
        .filter(|(decision, run)| *decision == BrowserAuditDecision::Denied && run == "run-a")
        .count();
    assert!(agent_clicks > 0, "the agent really contended for control");
    assert!(
        agent_paused > 0,
        "the agent was really paused at least once"
    );
    let mut user_in_control = false;
    for (decision, run) in decisions {
        match decision {
            BrowserAuditDecision::ControlTaken => user_in_control = true,
            BrowserAuditDecision::ControlReleased | BrowserAuditDecision::ControlExpired => {
                user_in_control = false;
            }
            BrowserAuditDecision::ClickAuthorized => assert!(
                !user_in_control || run == "operator-alice",
                "an agent click ran while the user held control"
            ),
            _ => {}
        }
    }
}

#[test]
fn takeover_audit_failure_leaves_the_agent_in_control() {
    let fixture = fixture();
    fixture.audit.fail();
    let error = fixture.take(&alice()).expect_err("audit outage");
    assert_eq!(error.code(), BrowserErrorCode::AuditUnavailable);
    fixture.audit.recover();
    fixture.agent_snapshot().expect("agent was never paused");
}

#[test]
fn brokers_without_a_takeover_policy_refuse_and_schemas_are_strict() {
    let fixture = fixture();
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let broker = BrowserBroker::new(
        FakeBrowserLauncher::new(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        clock,
        Arc::new(MemoryBrowserAuditSink::new()),
        leases,
        BrowserLimits::default(),
    );
    let (session_id, _page) = broker
        .start_blank_page(&agent(), &CancellationToken::new())
        .expect("start");
    let error = broker
        .take_control(&alice(), &session_id, &CancellationToken::new())
        .expect_err("no policy");
    assert_eq!(error.code(), BrowserErrorCode::TakeoverDenied);

    let session = fixture.session_id.as_str();
    let control = format!("bctl_{}", "a".repeat(32));
    for raw in [
        json!({"operation": "take_control", "session_id": session, "principal": ALICE}),
        json!({"operation": "take_control", "session_id": session, "ttl_ms": 999_999_999}),
        json!({"operation": "release_control", "session_id": session}),
        json!({"operation": "renew_control", "session_id": session, "control_id": "bctl_short"}),
        json!({"operation": "user_action", "session_id": session, "control_id": control, "action": {"kind": "evaluate", "expression": "1"}}),
        json!({"operation": "user_action", "session_id": session, "control_id": control, "action": {"kind": "autofill"}}),
        json!({"operation": "user_action", "session_id": session, "control_id": control, "action": {"kind": "click"}}),
        json!({"operation": "user_action", "session_id": session, "control_id": control, "action": {"kind": "navigate", "url": "javascript:alert(1)"}}),
        json!({"operation": "user_action", "session_id": session, "control_id": control, "lease_id": "lease-a", "action": {"kind": "snapshot"}}),
    ] {
        let error = BrowserRequest::from_json(raw.to_string().as_bytes()).expect_err("rejected");
        assert_eq!(error.code(), BrowserErrorCode::InvalidRequest, "{raw}");
    }
    assert!(TakeoverPolicy::try_new([("not-a-principal", "tenant-a", "workspace-a")]).is_err());
    assert!(
        TakeoverPolicy::try_new([
            (ALICE, "tenant-a", "workspace-a"),
            (ALICE, "tenant-a", "workspace-a")
        ])
        .is_err()
    );
    assert!(BrowserLimits::default().with_control_ttl_ms(9_999).is_err());
    assert!(
        BrowserLimits::default()
            .with_control_ttl_ms(600_001)
            .is_err()
    );
}
