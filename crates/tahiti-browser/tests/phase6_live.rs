//! Phase 6 exit gate evidence with real Chromium (ADR-032 to ADR-037): one
//! authenticated session through every browser capability, independent
//! workspace profiles, and measured broker overhead. Set `TAHITI_CHROMIUM`
//! (and `TAHITI_REQUIRE_CHROMIUM=1` in CI). `TAHITI_BENCH_RUNS` sets the
//! number of benchmark runs (default 10, at most 200).

mod support;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::RootCertStore;
use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    AccessibilitySnapshot, AutofillField, BrowserBroker, BrowserElementId, BrowserErrorCode,
    BrowserLauncher, BrowserLimits, BrowserProfileKeyReference, BrowserRequest, BrowserResponse,
    ChromiumLauncher, DownloadState, LaunchSpec, LocalBrowserProfileStore, MemoryBrowserAuditSink,
    MemoryBrowserProfileKeyProvider, SnapshotNode,
};
use tahiti_driver::CancellationToken;
use tahiti_egress::{EgressDecision, ProxyOptions};
use tahiti_manager::{LeaseManager, MemoryStateStore, SystemClock};
use tokio::runtime::Runtime;

use support::{
    BrowserMemory, LOGIN_PASSWORD, LOGIN_USERNAME, Live, LocalConnector, REPORT_CSV, Site,
    browser_memory, chromium, denied, directory_bytes, find, local_site_policy,
};

const USERNAME_GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const PASSWORD_GRANT: &str = "grant_fedcba9876543210fedcba9876543210";

fn start_live(runtime: &Runtime, executable: PathBuf) -> (Site, Live) {
    let site = runtime.block_on(Site::start());
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start(
        runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
    );
    (site, live)
}

/// Signs the agent's session in with the broker-held credential.
fn sign_in(live: &Live) {
    live.navigate("https://forms.example.com/login")
        .expect("open login page");
    live.approve(USERNAME_GRANT, AutofillField::Username);
    live.approve(PASSWORD_GRANT, AutofillField::Password);
    let email = live.element("textbox", "Email");
    live.autofill(&email, "username", USERNAME_GRANT)
        .expect("fill username");
    let password = live.element("textbox", "Password");
    live.autofill(&password, "password", PASSWORD_GRANT)
        .expect("fill password");
    let submit = live.element("button", "Sign in");
    assert_eq!(
        live.act("click", &submit, json!({})).expect("sign in"),
        "https://forms.example.com/account"
    );
}

fn signed_in(snapshot: &AccessibilitySnapshot) -> bool {
    find(snapshot.root(), "heading", "Signed in as ada").is_some()
}

fn element(snapshot: &AccessibilitySnapshot, role: &str, name: &str) -> String {
    find(snapshot.root(), role, name)
        .and_then(SnapshotNode::element_id)
        .unwrap_or_else(|| panic!("no {role} {name:?}"))
        .as_str()
        .to_owned()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Every form a leaked credential, cookie, or browser-control channel could
/// take in agent-visible output.
fn forbidden(live: &Live, site: &Site) -> Vec<Vec<u8>> {
    let mut forms = vec![
        LOGIN_PASSWORD.as_bytes().to_vec(),
        STANDARD
            .encode(format!("{LOGIN_USERNAME}\0{LOGIN_PASSWORD}"))
            .into_bytes(),
        b"c0rrect horse".to_vec(),
        b"c0rrect+horse".to_vec(),
        b"sid=".to_vec(),
        b"set-cookie".to_vec(),
        b"Set-Cookie".to_vec(),
        b"remote-debugging".to_vec(),
        b"DevToolsActivePort".to_vec(),
        b"ws://".to_vec(),
        b"devtools/browser".to_vec(),
        live.profile_root().to_string_lossy().as_bytes().to_vec(),
        live.downloads_root().to_string_lossy().as_bytes().to_vec(),
    ];
    let sessions = site.sessions.lock().expect("sessions").clone();
    assert!(!sessions.is_empty(), "the site issued a session cookie");
    forms.extend(sessions.into_iter().map(String::into_bytes));
    forms
}

/// Typed actions on the authenticated session; returns the agent's own
/// handle on the submit button for the takeover checks.
fn fill_order(live: &Live) -> BrowserElementId {
    live.navigate("https://forms.example.com/form")
        .expect("open form");
    let name = live.element("textbox", "Customer name");
    live.act("type_text", &name, json!({"text": "Ada Lovelace"}))
        .expect("type name");
    let size_select = live.element("combobox", "Size");
    live.act("select_option", &size_select, json!({"option": "Large"}))
        .expect("select size");
    live.element("button", "Submit order")
}

/// The operator pauses the agent, finishes the form, and hands back.
fn take_over_and_hand_back(live: &Live, site: &Site, agent_submit: &BrowserElementId) {
    let operator = Live::operator();
    let session = live.session();
    let BrowserResponse::ControlTaken {
        control_id,
        snapshot,
        ..
    } = live
        .send(
            &operator,
            &json!({"operation": "take_control", "session_id": session.as_str()}),
        )
        .expect("operator takes control")
    else {
        panic!("control expected");
    };
    assert_eq!(
        denied(live.act("click", agent_submit, json!({}))),
        BrowserErrorCode::ControlHeldByUser,
        "the agent is paused while the operator holds control"
    );
    let user_action = |action: serde_json::Value| {
        live.send(
            &operator,
            &json!({
                "operation": "user_action",
                "session_id": session.as_str(),
                "control_id": control_id.as_str(),
                "action": action,
            }),
        )
    };
    let BrowserResponse::ActionCompleted { page, .. } = user_action(json!({
        "kind": "click",
        "element_id": element(&snapshot, "button", "Submit order"),
    }))
    .expect("operator submits") else {
        panic!("page expected");
    };
    assert_eq!(page.url(), "https://forms.example.com/submit");
    live.send(
        &operator,
        &json!({
            "operation": "release_control",
            "session_id": session.as_str(),
            "control_id": control_id.as_str(),
        }),
    )
    .expect("operator releases");
    assert_eq!(
        user_action(json!({"kind": "snapshot"}))
            .expect_err("released control is stale")
            .code(),
        BrowserErrorCode::ControlInvalid
    );
    assert_eq!(
        denied(live.act("click", agent_submit, json!({}))),
        BrowserErrorCode::ElementExpired,
        "pre-takeover element IDs never act again"
    );
    assert!(
        find(live.snapshot().root(), "heading", "Order received").is_some(),
        "the agent re-observes the page the operator left"
    );
    let posted = site
        .hits()
        .into_iter()
        .find(|(_host, method, path, _body)| method == "POST" && path == "/submit")
        .expect("the submission");
    assert_eq!(posted.3, "customer=Ada+Lovelace&size=large");
}

/// Only the clean file leaves the quarantine.
fn download_through_quarantine(live: &Live) {
    live.navigate("https://forms.example.com/downloads")
        .expect("open downloads");
    for name in ["Quarterly report", "Invoice"] {
        let link = live.element("link", name);
        live.act("click", &link, json!({})).expect("download");
    }
    let downloads = live.settled_downloads();
    let published: Vec<_> = downloads
        .iter()
        .filter_map(|download| match download.state() {
            DownloadState::Published(artifact) => Some(artifact),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1, "only the clean file is published");
    assert_eq!(
        live.artifacts
            .read(published[0].artifact_id())
            .expect("artifact"),
        REPORT_CSV
    );
    assert!(downloads.iter().any(|download| download.state()
        == &DownloadState::Quarantined {
            reason: "malware".to_owned()
        }));
    assert_eq!(live.artifacts.object_count().expect("objects"), 1);
}

/// Raw CDP and script access never reach the browser.
fn assert_no_raw_access(live: &Live) {
    let session = live.session();
    for request in [
        json!({"operation": "cdp", "session_id": session.as_str(), "method": "Runtime.evaluate"}),
        json!({"operation": "navigate", "session_id": session.as_str(),
               "lease_id": live.lease.lease_id(), "sandbox_id": live.lease.sandbox_id(),
               "url": "javascript:document.cookie"}),
        json!({"operation": "navigate", "session_id": session.as_str(),
               "lease_id": live.lease.lease_id(), "sandbox_id": live.lease.sandbox_id(),
               "url": "https://forms.example.com/form", "script": "document.cookie"}),
        json!({"operation": "get_cookies", "session_id": session.as_str()}),
    ] {
        assert!(
            live.send(&live.owner, &request).is_err(),
            "{request} must be refused"
        );
    }
}

/// Unlisted and private destinations stay unreachable.
fn assert_no_egress_bypass(live: &Live, site: &Site) {
    assert_eq!(
        denied(live.navigate("https://unlisted.example.net/")),
        BrowserErrorCode::NavigationDenied
    );
    assert_eq!(
        denied(live.navigate("https://forms.example.com/redirect-private")),
        BrowserErrorCode::NavigationDenied
    );
    assert!(
        live.egress_decisions()
            .contains(&EgressDecision::DeniedByPolicy)
    );
    for (host, _method, _path, _body) in site.hits() {
        assert_eq!(
            host, "forms.example.com",
            "only the allowed origin was reached"
        );
    }
}

/// Nothing agent-visible carries a credential, cookie, or CDP channel.
fn assert_nothing_leaks(live: &Live, site: &Site) {
    let observed = live.observed_text();
    for secret in forbidden(live, site) {
        assert!(
            !contains(observed.as_bytes(), &secret),
            "{:?} reached a response, snapshot, or audit record",
            String::from_utf8_lossy(&secret)
        );
    }
    assert!(
        fs::read_dir(live.profile_root())
            .expect("profiles")
            .flatten()
            .all(|profile| !profile.path().join("DevToolsActivePort").exists()),
        "pipe mode never publishes a DevTools port"
    );
}

#[test]
fn real_chromium_authenticated_session_exposes_no_cookie_or_cdp_and_hands_over_safely() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let (site, live) = start_live(&runtime, executable);

    // Authenticated: the broker-held credential signs the session in.
    sign_in(&live);
    assert!(signed_in(&live.snapshot()));
    let agent_submit = fill_order(&live);
    take_over_and_hand_back(&live, &site, &agent_submit);
    download_through_quarantine(&live);
    assert_no_raw_access(&live);
    assert_no_egress_bypass(&live, &site);
    assert_nothing_leaks(&live, &site);
}

/// The broker profile directories, by name.
fn profiles(root: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(root)
        .expect("profile root")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("bprof_"))
        })
        .collect();
    found.sort();
    found
}

/// Whether a cookie store in `profile` holds a cookie for `host`. Cookie
/// hosts and names are plaintext columns even where values are encrypted.
fn profile_has_cookie_for(profile: &Path, host: &[u8]) -> bool {
    let mut pending = vec![profile.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                Ok(kind)
                    if kind.is_file()
                        && entry.file_name() == "Cookies"
                        && fs::read(entry.path()).is_ok_and(|bytes| contains(&bytes, host)) =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

#[test]
fn real_chromium_workspace_profiles_are_independent() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = start_live(&runtime, executable);
    sign_in(&live);

    // A second workspace of the same tenant runs at the same time on the
    // same broker and site, and is not signed in.
    let cancel = CancellationToken::new();
    let (peer_session, _page) = live
        .broker
        .start_blank_page(&live.peer, &cancel)
        .expect("peer browser");
    let account = json!({"url": "https://forms.example.com/account"});
    live.request_as(
        &live.peer,
        &live.peer_lease,
        &peer_session,
        "navigate",
        &account,
    )
    .expect("peer opens the account page");
    let peer_view = live.snapshot_as(&live.peer, &live.peer_lease, &peer_session);
    assert!(
        find(peer_view.root(), "heading", "Not signed in").is_some(),
        "the peer never sees the agent's session"
    );

    // Neither workspace can address the other's browser.
    for (principal, lease, session) in [
        (&live.peer, &live.peer_lease, live.session()),
        (&live.owner, &live.lease, peer_session.clone()),
    ] {
        assert_eq!(
            live.request_as(principal, lease, &session, "navigate", &account)
                .expect_err("foreign session")
                .code(),
            BrowserErrorCode::NotFound
        );
    }

    // Each workspace keeps its own private profile across restarts.
    live.restart_session();
    live.navigate("https://forms.example.com/account")
        .expect("reopen account");
    assert!(
        signed_in(&live.snapshot()),
        "the agent's login was retained"
    );
    live.broker
        .stop_session(&live.peer, &peer_session, &cancel)
        .expect("stop peer");
    let (peer_session, _page) = live
        .broker
        .start_blank_page(&live.peer, &cancel)
        .expect("restart peer");
    live.request_as(
        &live.peer,
        &live.peer_lease,
        &peer_session,
        "navigate",
        &account,
    )
    .expect("peer reopens");
    let peer_view = live.snapshot_as(&live.peer, &live.peer_lease, &peer_session);
    assert!(find(peer_view.root(), "heading", "Not signed in").is_some());
    live.broker
        .stop_session(&live.peer, &peer_session, &cancel)
        .expect("stop peer");

    let profiles = profiles(live.profile_root());
    assert_eq!(profiles.len(), 2, "one profile per workspace");
    for profile in &profiles {
        let mode = fs::metadata(profile).expect("profile").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{} is private", profile.display());
    }
    let holding: Vec<&PathBuf> = profiles
        .iter()
        .filter(|profile| profile_has_cookie_for(profile, b"forms.example.com"))
        .collect();
    assert_eq!(
        holding.len(),
        1,
        "only the signed-in workspace's profile holds the site session"
    );
}

/// `runs` from `TAHITI_BENCH_RUNS`, bounded.
fn bench_runs() -> usize {
    std::env::var("TAHITI_BENCH_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10)
        .clamp(3, 200)
}

/// Prints one gate measurement line and returns the p50 and p95.
fn report(metric: &str, samples: &mut [Duration]) -> (Duration, Duration) {
    samples.sort();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() * 95).div_ceil(100) - 1];
    println!(
        "phase6-overhead metric={metric} runs={} p50_ms={} p95_ms={}",
        samples.len(),
        p50.as_millis(),
        p95.as_millis()
    );
    (p50, p95)
}

/// Prints proportional memory and returns the figure the ceiling applies to.
/// Linux must report proportional memory, so shared pages count once; other
/// platforms fall back to the summed resident upper bound.
fn idle_memory_kib(idle: &BrowserMemory) -> u64 {
    assert!(
        idle.pss_kib.is_some() || !cfg!(target_os = "linux"),
        "Linux must report proportional browser memory"
    );
    if let Some(pss) = idle.pss_kib {
        println!("phase6-overhead metric=idle_pss kib={pss}");
        pss
    } else {
        println!("phase6-overhead metric=idle_pss unavailable");
        idle.rss_kib
    }
}

fn bench_owner(index: usize) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/browser-bench",
        "tenant-bench",
        &format!("workspace-bench-{index}"),
        "run-bench",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX / 2)
    .expect("credential")
}

/// Bare Chromium on a fresh profile with no broker: the comparison point.
fn bare_launches(executable: &Path, root: &Path, runs: usize) -> Vec<Duration> {
    let launcher =
        ChromiumLauncher::new(executable.to_path_buf(), Duration::from_secs(30)).expect("launcher");
    let pin = format!("{}=", "A".repeat(43));
    let bridge = "127.0.0.1:9".parse().expect("address");
    (0..runs)
        .map(|index| {
            let profile = root.join(format!("bprof_{index:032x}"));
            fs::create_dir(&profile).expect("profile");
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).expect("mode");
            let spec = LaunchSpec::new(&profile, bridge, &pin).expect("spec");
            let started = Instant::now();
            let mut process = launcher
                .launch(&spec, &CancellationToken::new())
                .expect("bare launch");
            let page = process
                .page_metadata(&CancellationToken::new())
                .expect("page");
            let elapsed = started.elapsed();
            assert_eq!(page.url(), "about:blank");
            process.terminate().expect("terminate");
            elapsed
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn real_chromium_browser_overhead_is_measured_and_bounded() {
    const CEILING: Duration = Duration::from_secs(15);
    const MAX_IDLE_MEMORY_KIB: u64 = 1536 * 1024;
    const MAX_PROFILE_KIB: u64 = 256 * 1024;
    let Some(executable) = chromium() else {
        return;
    };
    let runs = bench_runs();
    let bench = support::TestDirectory::new();
    let bare_root = bench.0.join("bare");
    let broker_root = bench.0.join("broker");
    fs::create_dir(&bare_root).expect("bare root");
    fs::create_dir(&broker_root).expect("broker root");

    let mut bare = bare_launches(&executable, &bare_root, runs);
    let (bare_p50, bare_p95) = report("bare_launch", &mut bare);

    let keys = MemoryBrowserProfileKeyProvider::try_new((0..runs).map(|index| {
        (
            (
                "tenant-bench".to_owned(),
                format!("workspace-bench-{index}"),
            ),
            BrowserProfileKeyReference::new(format!("keyref_bench_{index:016x}")).expect("key"),
        )
    }))
    .expect("keys");
    let broker = BrowserBroker::new(
        ChromiumLauncher::new(executable.clone(), Duration::from_secs(30)).expect("launcher"),
        LocalBrowserProfileStore::new(&broker_root).expect("store"),
        keys,
        SystemClock,
        Arc::new(MemoryBrowserAuditSink::new()),
        Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("leases")),
        BrowserLimits::default(),
    );
    let cancel = CancellationToken::new();
    let start = BrowserRequest::from_json(br#"{"operation":"start_blank_page"}"#).expect("start");

    // Cold: each workspace's first browser, on a profile that does not exist.
    let mut cold = Vec::new();
    let mut sessions = Vec::new();
    for index in 0..runs {
        let owner = bench_owner(index);
        let started = Instant::now();
        let BrowserResponse::SessionStarted { session_id, page } =
            broker.handle(&owner, &start, &cancel).expect("cold start")
        else {
            panic!("session expected");
        };
        cold.push(started.elapsed());
        assert_eq!(page.url(), "about:blank");
        broker
            .stop_session(&owner, &session_id, &cancel)
            .expect("stop");
        sessions.push(owner);
    }
    let (cold_p50, cold_p95) = report("cold_start", &mut cold);
    println!(
        "phase6-overhead metric=broker_cold_overhead p50_ms={}",
        cold_p50.saturating_sub(bare_p50).as_millis()
    );
    let first_profile = profiles(&broker_root)
        .into_iter()
        .map(|profile| directory_bytes(&profile))
        .min()
        .expect("profiles");

    // Warm: the same workspace again, on the profile it retained.
    let owner = &sessions[0];
    let mut warm = Vec::new();
    let mut idle = None;
    for _run in 0..runs {
        let started = Instant::now();
        let BrowserResponse::SessionStarted { session_id, .. } =
            broker.handle(owner, &start, &cancel).expect("warm start")
        else {
            panic!("session expected");
        };
        warm.push(started.elapsed());
        if idle.is_none() {
            std::thread::sleep(Duration::from_secs(2));
            idle = Some(browser_memory(&broker_root.to_string_lossy()));
        }
        broker
            .stop_session(owner, &session_id, &cancel)
            .expect("stop");
    }
    let (_warm_p50, warm_p95) = report("warm_start", &mut warm);
    let idle = idle.expect("idle memory");
    println!("phase6-overhead metric=idle_rss kib={}", idle.rss_kib);
    let idle_kib = idle_memory_kib(&idle);
    let grown = profiles(&broker_root)
        .iter()
        .map(|profile| directory_bytes(profile))
        .max()
        .expect("profiles");
    println!(
        "phase6-overhead metric=profile_growth first_session_kib={} after_{}_sessions_kib={}",
        first_profile / 1024,
        runs + 1,
        grown / 1024
    );

    // Typed operations and login retention on a real authenticated session.
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = start_live(&runtime, executable);
    sign_in(&live);
    let mut navigate = Vec::new();
    let mut snapshot = Vec::new();
    let mut action = Vec::new();
    for _run in 0..runs {
        let started = Instant::now();
        live.navigate("https://forms.example.com/form")
            .expect("navigate");
        navigate.push(started.elapsed());
        let started = Instant::now();
        let view = live.snapshot();
        snapshot.push(started.elapsed());
        let name = find(view.root(), "textbox", "Customer name")
            .and_then(SnapshotNode::element_id)
            .expect("name")
            .clone();
        let started = Instant::now();
        live.act("type_text", &name, json!({"text": "Ada"}))
            .expect("type");
        action.push(started.elapsed());
    }
    report("navigate", &mut navigate);
    let (snapshot_p50, _) = report("snapshot", &mut snapshot);
    let (action_p50, _) = report("action", &mut action);
    let mut retained = 0;
    for _run in 0..runs {
        live.restart_session();
        live.navigate("https://forms.example.com/account")
            .expect("account");
        retained += usize::from(signed_in(&live.snapshot()));
    }
    println!("phase6-overhead metric=login_retention retained={retained} runs={runs}");

    // Loose ceilings: they catch gross regressions, not tuning noise.
    assert!(bare_p95 < CEILING && cold_p95 < CEILING && warm_p95 < CEILING);
    assert!(snapshot_p50 < Duration::from_secs(2), "snapshot latency");
    assert!(action_p50 < Duration::from_secs(5), "action latency");
    assert!(
        idle_kib > 0 && idle_kib < MAX_IDLE_MEMORY_KIB,
        "idle browser memory {idle_kib} KiB"
    );
    assert!(grown / 1024 < MAX_PROFILE_KIB, "profile growth");
    assert_eq!(retained, runs, "every restart kept the login");
}
