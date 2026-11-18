use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    BrowserAuditDecision, BrowserBroker, BrowserErrorCode, BrowserLimits,
    BrowserProfileKeyReference, BrowserProfileRecord, BrowserProfileStore, BrowserRequest,
    BrowserResponse, BrowserRetrySafety, FakeBrowserLauncher, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider, ProfileMount, ProfileStoreError,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::{
    Clock, FakeClock, LeaseManager, LeaseRequest, ManagerError, MemoryStateStore,
};

const NOW_MS: u64 = 100_000;
const KEY_A: &str = "keyref_browser_a_0123456789abcdef";
const KEY_B: &str = "keyref_browser_b_0123456789abcdef";

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

fn leases() -> Arc<LeaseManager<MemoryStateStore, FakeClock>> {
    Arc::new(LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS)).expect("leases"))
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-browser-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test directory");
        Self(path.canonicalize().expect("canonical test directory"))
    }

    fn path(&self) -> &Path {
        &self.0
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
    .bind_verified_credential(NOW_MS + 60_000)
    .expect("credential")
}

fn keys() -> MemoryBrowserProfileKeyProvider {
    MemoryBrowserProfileKeyProvider::try_new([
        (
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new(KEY_A).expect("key ref"),
        ),
        (
            ("tenant-a", "workspace-b"),
            BrowserProfileKeyReference::new(KEY_B).expect("key ref"),
        ),
    ])
    .expect("key provider")
}

struct Fixture<S: BrowserProfileStore = LocalBrowserProfileStore> {
    broker: BrowserBroker<FakeBrowserLauncher, S, MemoryBrowserProfileKeyProvider, FakeClock>,
    launcher: FakeBrowserLauncher,
    keys: MemoryBrowserProfileKeyProvider,
    audit: Arc<MemoryBrowserAuditSink>,
    _directory: TestDirectory,
    root: PathBuf,
}

fn fixture() -> Fixture {
    let directory = TestDirectory::new();
    let root = directory.path().to_path_buf();
    let store = LocalBrowserProfileStore::new(&root).expect("profile store");
    fixture_with_store(directory, root, store, BrowserLimits::default())
}

fn fixture_with_store<S: BrowserProfileStore>(
    directory: TestDirectory,
    root: PathBuf,
    store: S,
    limits: BrowserLimits,
) -> Fixture<S> {
    let launcher = FakeBrowserLauncher::new();
    let keys = keys();
    let audit = Arc::new(MemoryBrowserAuditSink::new());
    let broker = BrowserBroker::new(
        launcher.clone(),
        store,
        keys.clone(),
        FakeClock::new(NOW_MS),
        audit.clone(),
        leases(),
        limits,
    );
    Fixture {
        broker,
        launcher,
        keys,
        audit,
        _directory: directory,
        root,
    }
}

fn start(fixture: &Fixture<impl BrowserProfileStore>, owner: &AuthorizationContext) -> String {
    let request =
        BrowserRequest::from_json(br#"{"operation":"start_blank_page"}"#).expect("typed request");
    match fixture
        .broker
        .handle(owner, &request, &CancellationToken::new())
        .expect("start blank page")
    {
        BrowserResponse::SessionStarted { session_id, page } => {
            assert_eq!(page.url(), "about:blank");
            session_id.as_str().to_owned()
        }
        other => panic!("unexpected response: {other:?}"),
    }
}

fn request(json: &str) -> BrowserRequest {
    BrowserRequest::from_json(json.as_bytes()).expect("typed request")
}

#[test]
fn broker_starts_blank_page_and_returns_only_bounded_metadata() {
    let fixture = fixture();
    let owner = identity("workspace-a", "run-a");
    let request =
        BrowserRequest::from_json(br#"{"operation":"start_blank_page"}"#).expect("typed request");

    let response = fixture
        .broker
        .handle(&owner, &request, &CancellationToken::new())
        .expect("start blank page");
    let rendered = serde_json::to_string(&response).expect("serialize response");
    let value: serde_json::Value = serde_json::from_str(&rendered).expect("response json");

    assert_eq!(value["result"], "session_started");
    assert_eq!(value["page"]["url"], "about:blank");
    assert!(
        value["page"]["title"]
            .as_str()
            .is_some_and(|t| t.len() <= 256)
    );
    let session_id = value["session_id"].as_str().expect("session id");
    assert!(session_id.starts_with("bsess_") && session_id.len() == 38);
    assert_eq!(
        value.as_object().expect("object").len(),
        3,
        "response carries only result, session_id, and page"
    );
    assert_eq!(value["page"].as_object().expect("page").len(), 2);
    for forbidden in [
        KEY_A,
        "keyref_",
        "bprof_",
        "tenant-a",
        "workspace-a",
        "user-data-dir",
        "ws://",
        fixture.root.to_str().expect("utf-8 root"),
    ] {
        assert!(!rendered.contains(forbidden), "response leaked {forbidden}");
    }
    assert_eq!(fixture.launcher.launches(), 1);
    assert_eq!(fixture.launcher.live_processes(), 1);

    let metadata = fixture
        .broker
        .handle(
            &owner,
            &self::request(&format!(
                r#"{{"operation":"page_metadata","session_id":"{session_id}"}}"#
            )),
            &CancellationToken::new(),
        )
        .expect("page metadata");
    assert!(matches!(
        metadata,
        BrowserResponse::PageMetadata { ref page } if page.url() == "about:blank"
    ));

    let events = fixture.audit.events().expect("audit events");
    assert_eq!(events[0].decision(), BrowserAuditDecision::StartAuthorized);
    assert!(
        events
            .iter()
            .any(|event| event.decision() == BrowserAuditDecision::MetadataAuthorized)
    );
    assert!(events.iter().all(|event| {
        event.tenant() == "tenant-a"
            && event.workspace() == "workspace-a"
            && event.run() == "run-a"
            && event.profile_id().starts_with("bprof_")
            && event.at_unix_ms() == NOW_MS
            && format!("{event:?}") == "BrowserAuditEvent { redacted: true }"
    }));
}

#[test]
fn launch_exposes_no_cdp_port_inherited_environment_or_shared_profile() {
    let fixture = fixture();
    start(&fixture, &identity("workspace-a", "run-a"));
    start(&fixture, &identity("workspace-b", "run-b"));

    let specs = fixture.launcher.specs();
    assert_eq!(specs.len(), 2);
    for spec in &specs {
        let arguments = spec.arguments();
        assert!(arguments.iter().any(|arg| arg == "--remote-debugging-pipe"));
        assert!(arguments.iter().any(|arg| arg == "--headless=new"));
        let proxy = arguments
            .iter()
            .find_map(|arg| arg.strip_prefix("--proxy-server=http://127.0.0.1:"))
            .and_then(|port| port.parse::<u16>().ok())
            .expect("the only proxy is the session's loopback egress bridge");
        assert_ne!(proxy, 0);
        let pin = arguments
            .iter()
            .find_map(|arg| arg.strip_prefix("--ignore-certificate-errors-spki-list="))
            .expect("Chromium pins exactly the session authority");
        assert_eq!(pin.len(), 44);
        assert!(!pin.contains(','), "a single pinned authority");
        for required in [
            "--proxy-bypass-list=<-loopback>",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--block-new-web-contents",
        ] {
            assert!(
                arguments.iter().any(|arg| arg == required),
                "browser network must stay closed: {required}"
            );
        }
        assert_eq!(arguments.last().map(String::as_str), Some("about:blank"));
        for argument in arguments {
            for forbidden in [
                "--remote-debugging-port",
                "--remote-debugging-address",
                "--remote-allow-origins",
                "--no-sandbox",
                "--disable-web-security",
                "--load-extension",
            ] {
                assert!(
                    !argument.starts_with(forbidden),
                    "launch argument {forbidden} must never be passed"
                );
            }
        }

        let profile = spec.profile_dir();
        assert!(profile.starts_with(&fixture.root));
        assert_eq!(profile.parent(), Some(fixture.root.as_path()));
        let name = profile.file_name().and_then(|n| n.to_str()).expect("name");
        assert!(name.starts_with("bprof_") && name.len() == 38);
        assert!(
            arguments
                .iter()
                .any(|arg| *arg == format!("--user-data-dir={}", profile.display()))
        );
        let mode = fs::metadata(profile).expect("profile").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "profile is private to the broker user");

        let names: Vec<&str> = spec
            .environment()
            .iter()
            .map(|(name, _value)| name.as_str())
            .collect();
        assert_eq!(names, ["HOME", "PATH", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"]);
        for (_name, value) in spec.environment() {
            assert!(value == "/usr/bin:/bin" || Path::new(value).starts_with(profile));
        }
    }
    assert_ne!(specs[0].profile_dir(), specs[1].profile_dir());
    let proxies: Vec<&String> = specs
        .iter()
        .flat_map(|spec| {
            spec.arguments()
                .iter()
                .filter(|arg| arg.starts_with("--proxy-server="))
        })
        .collect();
    assert_ne!(proxies[0], proxies[1], "each session has its own bridge");
}

#[test]
fn typed_api_rejects_cdp_identity_paths_unknown_fields_and_oversized_input() {
    let oversized = format!(
        r#"{{"operation":"start_blank_page","pad":"{}"}}"#,
        "x".repeat(2_048)
    );
    for raw in [
        r#"{"method":"Runtime.evaluate","params":{"expression":"document.cookie"}}"#,
        r#"{"operation":"cdp","method":"Network.getAllCookies"}"#,
        r#"{"operation":"evaluate","expression":"1"}"#,
        r#"{"operation":"start_blank_page","tenant":"tenant-b"}"#,
        r#"{"operation":"start_blank_page","workspace":"workspace-b"}"#,
        r#"{"operation":"start_blank_page","profile_dir":"/tmp/other"}"#,
        r#"{"operation":"start_blank_page","url":"https://example.com"}"#,
        r#"{"operation":"page_metadata"}"#,
        r#"{"operation":"page_metadata","session_id":"../bprof_x"}"#,
        r#"{"operation":"page_metadata","session_id":"bsess_ZZZZ"}"#,
        r#"{"operation":"stop_session","session_id":"bsess_0123456789abcdef0123456789abcdef","x":1}"#,
        r#"{"operation":"start_blank_page"} trailing"#,
        "[]",
        "",
        oversized.as_str(),
    ] {
        let error = BrowserRequest::from_json(raw.as_bytes()).expect_err("request rejected");
        assert_eq!(error.code(), BrowserErrorCode::InvalidRequest);
        assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
        assert!(!error.to_string().contains("cookie"));
        assert_eq!(format!("{error:?}"), "BrowserError { redacted: true }");
    }
    assert!(BrowserRequest::from_json(&[0xff, 0xfe]).is_err());
}

#[test]
fn sessions_are_bound_to_authenticated_tenant_workspace_and_run() {
    let fixture = fixture();
    let owner = identity("workspace-a", "run-a");
    let session_id = start(&fixture, &owner);
    let metadata = request(&format!(
        r#"{{"operation":"page_metadata","session_id":"{session_id}"}}"#
    ));
    let stop = request(&format!(
        r#"{{"operation":"stop_session","session_id":"{session_id}"}}"#
    ));

    for intruder in [
        identity("workspace-b", "run-a"),
        identity("workspace-a", "run-other"),
    ] {
        for operation in [&metadata, &stop] {
            let error = fixture
                .broker
                .handle(&intruder, operation, &CancellationToken::new())
                .expect_err("foreign session hidden");
            assert_eq!(error.code(), BrowserErrorCode::NotFound);
        }
    }
    assert_eq!(
        fixture.launcher.live_processes(),
        1,
        "owner session survives"
    );
    let denials = fixture
        .audit
        .events()
        .expect("events")
        .into_iter()
        .filter(|event| event.decision() == BrowserAuditDecision::Denied)
        .count();
    assert_eq!(denials, 4);

    let unknown = request(
        r#"{"operation":"page_metadata","session_id":"bsess_0123456789abcdef0123456789abcdef"}"#,
    );
    let error = fixture
        .broker
        .handle(&owner, &unknown, &CancellationToken::new())
        .expect_err("unknown session");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);

    fixture
        .broker
        .handle(&owner, &stop, &CancellationToken::new())
        .expect("owner stop");
    assert_eq!(fixture.launcher.live_processes(), 0);
}

struct FailingClock;

impl Clock for FailingClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        Err(LeaseRequest::new("", "sandbox", 1).expect_err("invalid request"))
    }
}

#[test]
fn broker_and_auth_dependency_failures_deny_without_launching() {
    let start_request = request(r#"{"operation":"start_blank_page"}"#);
    let owner = identity("workspace-a", "run-a");

    let fixture = fixture();
    fixture.keys.fail();
    let error = fixture
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("key provider outage");
    assert_eq!(error.code(), BrowserErrorCode::KeyUnavailable);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    assert_eq!(
        fixture.audit.events().expect("events")[0].decision(),
        BrowserAuditDecision::Denied
    );
    fixture.keys.recover();

    fixture.audit.fail();
    let error = fixture
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("audit outage");
    assert_eq!(error.code(), BrowserErrorCode::AuditUnavailable);
    fixture.audit.recover();

    let unknown_workspace = identity("workspace-unmapped", "run-a");
    let error = fixture
        .broker
        .handle(
            &unknown_workspace,
            &start_request,
            &CancellationToken::new(),
        )
        .expect_err("no profile key mapping");
    assert_eq!(error.code(), BrowserErrorCode::KeyUnavailable);

    let expired = IdentityBinding::new(
        "spiffe://tahiti.test/workload/expired",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(NOW_MS)
    .expect("credential");
    let error = fixture
        .broker
        .handle(&expired, &start_request, &CancellationToken::new())
        .expect_err("expired identity");
    assert_eq!(error.code(), BrowserErrorCode::IdentityExpired);

    let unauthenticated = IdentityBinding::new(
        "spiffe://tahiti.test/workload/unbound",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity");
    let error = fixture
        .broker
        .handle(
            unauthenticated.context(),
            &start_request,
            &CancellationToken::new(),
        )
        .expect_err("identity without verified credential");
    assert_eq!(error.code(), BrowserErrorCode::IdentityExpired);

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .broker
        .handle(&owner, &start_request, &cancelled)
        .expect_err("cancelled");
    assert_eq!(error.code(), BrowserErrorCode::Cancelled);

    assert_eq!(
        fixture.launcher.launches(),
        0,
        "no dependency failure launched"
    );

    let directory = TestDirectory::new();
    let root = directory.path().to_path_buf();
    let store = LocalBrowserProfileStore::new(&root).expect("store");
    store.fail();
    let failing_store = fixture_with_store(directory, root, store, BrowserLimits::default());
    let error = failing_store
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("profile store outage");
    assert_eq!(error.code(), BrowserErrorCode::ProfileUnavailable);
    assert_eq!(failing_store.launcher.launches(), 0);
}

#[test]
fn clock_outage_denies_without_launching() {
    let start_request = request(r#"{"operation":"start_blank_page"}"#);
    let owner = identity("workspace-a", "run-a");
    let directory = TestDirectory::new();
    let launcher = FakeBrowserLauncher::new();
    let clockless = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(directory.path()).expect("store"),
        keys(),
        FailingClock,
        Arc::new(MemoryBrowserAuditSink::new()),
        leases(),
        BrowserLimits::default(),
    );
    let error = clockless
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("clock outage");
    assert_eq!(error.code(), BrowserErrorCode::ClockUnavailable);
    assert_eq!(launcher.launches(), 0);
}

#[test]
fn launch_and_metadata_failures_release_profile_and_leave_no_process() {
    let fixture = fixture();
    let owner = identity("workspace-a", "run-a");
    let start_request = request(r#"{"operation":"start_blank_page"}"#);

    fixture.launcher.fail_launch();
    let error = fixture
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("launch failure");
    assert_eq!(error.code(), BrowserErrorCode::LaunchFailed);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Safe);
    fixture.launcher.recover();

    fixture.launcher.fail_metadata();
    let error = fixture
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("metadata failure");
    assert_eq!(error.code(), BrowserErrorCode::BrowserUnavailable);
    assert_eq!(
        fixture.launcher.live_processes(),
        0,
        "failed browser reaped"
    );
    fixture.launcher.recover();

    fixture
        .launcher
        .return_page("https://attacker.test/", "not blank");
    let error = fixture
        .broker
        .handle(&owner, &start_request, &CancellationToken::new())
        .expect_err("unexpected initial page");
    assert_eq!(error.code(), BrowserErrorCode::Integrity);
    assert_eq!(fixture.launcher.live_processes(), 0);
    fixture.launcher.recover();

    start(&fixture, &owner);
    assert_eq!(fixture.launcher.live_processes(), 1);
}

#[test]
fn one_browser_per_profile_and_bounded_session_capacity() {
    let directory = TestDirectory::new();
    let root = directory.path().to_path_buf();
    let store = LocalBrowserProfileStore::new(&root).expect("store");
    let fixture = fixture_with_store(
        directory,
        root,
        store,
        BrowserLimits::new(1).expect("limit"),
    );
    let start_request = request(r#"{"operation":"start_blank_page"}"#);

    start(&fixture, &identity("workspace-a", "run-a"));
    let error = fixture
        .broker
        .handle(
            &identity("workspace-a", "run-b"),
            &start_request,
            &CancellationToken::new(),
        )
        .expect_err("profile in use");
    assert_eq!(error.code(), BrowserErrorCode::Conflict);
    assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);

    let error = fixture
        .broker
        .handle(
            &identity("workspace-b", "run-b"),
            &start_request,
            &CancellationToken::new(),
        )
        .expect_err("capacity exhausted");
    assert_eq!(error.code(), BrowserErrorCode::CapacityExceeded);
    assert_eq!(fixture.launcher.launches(), 1);

    assert!(BrowserLimits::new(0).is_err());
    assert!(BrowserLimits::new(10_000).is_err());
}

#[test]
fn stop_terminates_browser_and_profile_persists_for_next_run() {
    let fixture = fixture();
    let first = identity("workspace-a", "run-a");
    let session_id = start(&fixture, &first);
    let profile = fixture.launcher.specs()[0].profile_dir().to_path_buf();
    fs::write(profile.join("Cookies"), b"retained login fixture").expect("profile fixture");

    let stop = request(&format!(
        r#"{{"operation":"stop_session","session_id":"{session_id}"}}"#
    ));
    let response = fixture
        .broker
        .handle(&first, &stop, &CancellationToken::new())
        .expect("stop");
    assert!(matches!(response, BrowserResponse::SessionStopped { .. }));
    assert_eq!(fixture.launcher.live_processes(), 0);
    let error = fixture
        .broker
        .handle(&first, &stop, &CancellationToken::new())
        .expect_err("stopped session is gone");
    assert_eq!(error.code(), BrowserErrorCode::NotFound);

    start(&fixture, &identity("workspace-a", "run-next"));
    let specs = fixture.launcher.specs();
    assert_eq!(specs[1].profile_dir(), profile);
    assert_eq!(
        fs::read(profile.join("Cookies")).expect("retained"),
        b"retained login fixture"
    );
    assert!(
        fixture
            .audit
            .events()
            .expect("events")
            .iter()
            .any(|event| event.decision() == BrowserAuditDecision::StopAuthorized)
    );
}

#[test]
fn dropping_broker_terminates_every_browser() {
    let fixture = fixture();
    start(&fixture, &identity("workspace-a", "run-a"));
    start(&fixture, &identity("workspace-b", "run-b"));
    let launcher = fixture.launcher.clone();
    assert_eq!(launcher.live_processes(), 2);
    drop(fixture);
    assert_eq!(launcher.live_processes(), 0);
}

#[derive(Clone, Copy)]
enum Tamper {
    Unencrypted,
    Abandoned,
    ForeignOwner,
    ForeignKey,
}

struct TamperingStore {
    inner: LocalBrowserProfileStore,
    tamper: Tamper,
}

impl BrowserProfileStore for TamperingStore {
    fn ensure(
        &self,
        desired: &BrowserProfileRecord,
    ) -> Result<BrowserProfileRecord, ProfileStoreError> {
        let record = self.inner.ensure(desired)?;
        let foreign_owner = "0".repeat(32);
        let foreign_key = BrowserProfileKeyReference::new(KEY_B).expect("key");
        let (owner, key, encrypted, abandoned) = match self.tamper {
            Tamper::Unencrypted => (record.owner_binding(), record.key_reference(), false, false),
            Tamper::Abandoned => (record.owner_binding(), record.key_reference(), true, true),
            Tamper::ForeignOwner => (foreign_owner.as_str(), record.key_reference(), true, false),
            Tamper::ForeignKey => (record.owner_binding(), &foreign_key, true, false),
        };
        BrowserProfileRecord::from_metadata(
            record.profile_id(),
            owner,
            key.clone(),
            encrypted,
            abandoned,
        )
        .map_err(|_error| ProfileStoreError::unavailable())
    }

    fn acquire(
        &self,
        profile_id: &str,
        session_id: &str,
    ) -> Result<ProfileMount, ProfileStoreError> {
        self.inner.acquire(profile_id, session_id)
    }

    fn release(&self, profile_id: &str, session_id: &str) -> Result<(), ProfileStoreError> {
        self.inner.release(profile_id, session_id)
    }
}

#[test]
fn unencrypted_abandoned_or_relabelled_profiles_never_launch() {
    for tamper in [
        Tamper::Unencrypted,
        Tamper::Abandoned,
        Tamper::ForeignOwner,
        Tamper::ForeignKey,
    ] {
        let directory = TestDirectory::new();
        let root = directory.path().to_path_buf();
        let store = TamperingStore {
            inner: LocalBrowserProfileStore::new(&root).expect("store"),
            tamper,
        };
        let fixture = fixture_with_store(directory, root, store, BrowserLimits::default());
        let error = fixture
            .broker
            .handle(
                &identity("workspace-a", "run-a"),
                &request(r#"{"operation":"start_blank_page"}"#),
                &CancellationToken::new(),
            )
            .expect_err("integrity failure");
        assert_eq!(error.code(), BrowserErrorCode::Integrity);
        assert_eq!(error.retry_safety(), BrowserRetrySafety::Never);
        assert_eq!(fixture.launcher.launches(), 0);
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
}

#[test]
fn profile_store_rejects_unsafe_roots_and_identifiers() {
    assert!(LocalBrowserProfileStore::new(Path::new("relative/profiles")).is_err());
    assert!(LocalBrowserProfileStore::new(Path::new("/nonexistent/tahiti/browser")).is_err());

    let directory = TestDirectory::new();
    let store = LocalBrowserProfileStore::new(directory.path()).expect("store");
    for invalid in [
        "../escape",
        "bprof_..",
        "bprof_/etc",
        "vol_0123456789abcdef0123456789abcdef",
    ] {
        assert!(
            store
                .acquire(invalid, "bsess_0123456789abcdef0123456789abcdef")
                .is_err()
        );
    }
    assert!(BrowserProfileKeyReference::new("raw-key-bytes").is_err());
    assert_eq!(
        format!("{:?}", BrowserProfileKeyReference::new(KEY_A).expect("key")),
        "BrowserProfileKeyReference { redacted: true }"
    );
}
