//! Real Chromium login with a broker-held credential through the credential
//! broker (ADR-024 to ADR-027) and the lease-bound egress proxy. Set
//! `TAHITI_CHROMIUM` (and `TAHITI_REQUIRE_CHROMIUM=1` in CI).

mod support;

use std::{fs, path::Path, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::RootCertStore;
use tahiti_browser::{AutofillField, BrowserErrorCode};
use tahiti_egress::ProxyOptions;
use tokio::runtime::Runtime;

use support::{
    LOGIN_PASSWORD, LOGIN_USERNAME, Live, LocalConnector, Site, chromium, denied, find,
    form_fields, local_site_policy,
};

const USERNAME_GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const PASSWORD_GRANT: &str = "grant_fedcba9876543210fedcba9876543210";
const OTHER_GRANT: &str = "grant_00000000000000000000000000000001";

/// Every regular file under `root`, recursively, with its bytes.
fn files(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_file() => {
                    if let Ok(bytes) = fs::read(&path) {
                        found.push((path, bytes));
                    }
                }
                _ => {}
            }
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Representations a leaked secret could take.
fn secret_forms() -> Vec<Vec<u8>> {
    vec![
        LOGIN_PASSWORD.as_bytes().to_vec(),
        STANDARD
            .encode(format!("{LOGIN_USERNAME}\0{LOGIN_PASSWORD}"))
            .into_bytes(),
        b"c0rrect horse".to_vec(),
        "c0rrect%20horse".as_bytes().to_vec(),
        b"c0rrect+horse".to_vec(),
    ]
}

/// The profile holds the site session but never the credential itself.
fn assert_profile_holds_no_credential(profile_root: &Path) {
    let profile_files = files(profile_root);
    assert!(
        profile_files
            .iter()
            .any(|(path, _bytes)| path.ends_with("Cookies")),
        "cookies are stored in the profile"
    );
    for (path, bytes) in &profile_files {
        for secret in secret_forms() {
            assert!(
                !contains(bytes, &secret),
                "the password was persisted in {}",
                path.display()
            );
        }
        if path.ends_with("Login Data") {
            assert!(
                !contains(bytes, LOGIN_USERNAME.as_bytes()),
                "the browser saved the credential"
            );
        }
    }
}

#[test]
fn real_chromium_signs_in_with_a_broker_held_secret_that_never_surfaces() {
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
    let filled = live.snapshot();
    let field = find(filled.root(), "textbox", "Password").expect("password field");
    assert!(field.has_value(), "the field holds the secret");
    assert_eq!(
        field.children().len(),
        0,
        "field contents are never rendered"
    );

    let nickname = live.element("textbox", "Nickname");
    live.approve(OTHER_GRANT, AutofillField::Password);
    assert_eq!(
        denied(live.autofill(&nickname, "password", OTHER_GRANT)),
        BrowserErrorCode::ElementNotActionable,
        "a password never goes into a plain text field"
    );
    let password = live.element("textbox", "Password");
    assert_eq!(
        denied(live.autofill(&password, "password", PASSWORD_GRANT)),
        BrowserErrorCode::AutofillDenied,
        "single-use grant cannot be replayed"
    );

    let submit = live.element("button", "Sign in");
    let url = live
        .act("click", &submit, serde_json::json!({}))
        .expect("sign in");
    assert_eq!(url, "https://forms.example.com/account");
    let account = live.snapshot();
    assert!(
        find(account.root(), "heading", "Signed in as ada").is_some(),
        "the broker-held credential signed the session in"
    );
    let posted = site
        .hits()
        .into_iter()
        .find(|(_host, method, path, _body)| method == "POST" && path == "/session")
        .expect("login posted");
    let fields = form_fields(&posted.3);
    assert!(fields.contains(&("email".to_owned(), LOGIN_USERNAME.to_owned())));
    assert!(fields.contains(&("password".to_owned(), LOGIN_PASSWORD.to_owned())));

    // The session lives only in the browser profile: a new browser on the
    // same retained profile is still signed in.
    live.restart_session();
    live.navigate("https://forms.example.com/account")
        .expect("reopen account");
    let resumed = live.snapshot();
    assert!(
        find(resumed.root(), "heading", "Signed in as ada").is_some(),
        "the session cookie persisted in the profile"
    );

    let observed = live.observed_text();
    let session_ids = site.sessions.lock().expect("sessions").clone();
    assert_ne!(session_ids.len(), 0, "the site issued a session");
    for secret in secret_forms()
        .into_iter()
        .chain(session_ids.iter().map(|id| id.as_bytes().to_vec()))
    {
        assert!(
            !contains(observed.as_bytes(), &secret),
            "a credential or session value reached a response, snapshot, or audit record"
        );
    }

    assert_profile_holds_no_credential(live.profile_root());
    linux::assert_no_process_carries(&secret_forms());
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;

    /// No process this user can inspect has the secret in its arguments or
    /// environment.
    pub(super) fn assert_no_process_carries(secrets: &[Vec<u8>]) {
        let pids = fs::read_dir("/proc")
            .expect("/proc")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok());
        for pid in pids {
            for file in ["cmdline", "environ"] {
                let Ok(bytes) = fs::read(format!("/proc/{pid}/{file}")) else {
                    continue;
                };
                for secret in secrets {
                    assert!(
                        !super::contains(&bytes, secret),
                        "process {pid} {file} carries the secret"
                    );
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    pub(super) fn assert_no_process_carries(_secrets: &[Vec<u8>]) {}
}

#[test]
fn real_chromium_never_types_a_secret_where_focus_was_moved() {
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
    live.navigate("https://forms.example.com/login-steal")
        .expect("open focus-stealing login page");
    std::thread::sleep(std::time::Duration::from_millis(500));
    live.approve(PASSWORD_GRANT, AutofillField::Password);
    let password = live.element("textbox", "Password");
    live.autofill(&password, "password", PASSWORD_GRANT)
        .expect("fill password");
    std::thread::sleep(std::time::Duration::from_millis(1_000));
    let filled = live.snapshot();
    assert!(
        find(filled.root(), "textbox", "Password")
            .is_some_and(tahiti_browser::SnapshotNode::has_value),
        "the approved main-frame field received the secret"
    );
    for (host, _method, path, _body) in site.hits() {
        assert!(
            !(host == "other.example.com" && path == "/leak"),
            "the secret was typed into a cross-origin frame"
        );
    }
}
