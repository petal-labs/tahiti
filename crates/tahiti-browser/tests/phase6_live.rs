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
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tahiti_browser::{
    AccessibilitySnapshot, BrowserElementId, BrowserErrorCode, BrowserResponse, DownloadState,
    SnapshotNode,
};
use tahiti_driver::CancellationToken;
use tahiti_egress::EgressDecision;
use tokio::runtime::Runtime;

use support::{
    LOGIN_PASSWORD, LOGIN_USERNAME, Live, ProfileRoot, REPORT_CSV, Site, chromium, denied, find,
    overhead::{self, profiles, sign_in, signed_in},
};

fn start_live(runtime: &Runtime, executable: PathBuf) -> (Site, Live) {
    overhead::start_live_on(
        runtime,
        executable,
        ProfileRoot::Temporary(support::TestDirectory::new()),
        None,
    )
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

#[test]
fn real_chromium_browser_overhead_is_measured_and_bounded() {
    let Some(executable) = chromium() else {
        return;
    };
    let bench = support::TestDirectory::new();
    overhead::measure(
        &executable,
        &bench.0,
        ProfileRoot::Temporary(support::TestDirectory::new()),
        overhead::bench_runs(),
    )
    .assert_bounded();
}
