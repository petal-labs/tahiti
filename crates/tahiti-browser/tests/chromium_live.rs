//! Real headless Chromium contract. Set `TAHITI_CHROMIUM` to an absolute
//! Chromium or Chrome executable; `TAHITI_REQUIRE_CHROMIUM=1` turns a missing
//! executable into a failure so CI cannot silently skip the boundary.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tahiti_auth::IdentityBinding;
use tahiti_browser::{
    BrowserBroker, BrowserLauncher, BrowserLimits, BrowserProfileKeyReference, BrowserRequest,
    BrowserResponse, ChromiumLauncher, LaunchSpec, LocalBrowserProfileStore,
    MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::{LeaseManager, MemoryStateStore, SystemClock};

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-chromium-test-{}-{}",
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

/// Well-formed SPKI pin that matches no authority.
static PIN: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("{}=", "A".repeat(43)));

/// Loopback discard port: nothing listens, so every connection fails.
fn closed_bridge() -> std::net::SocketAddr {
    "127.0.0.1:9".parse().expect("address")
}

fn launcher(executable: PathBuf) -> ChromiumLauncher {
    ChromiumLauncher::new(executable, Duration::from_secs(30)).expect("chromium launcher")
}

#[test]
fn real_chromium_broker_starts_blank_page_over_pipe_and_retains_private_profile() {
    let Some(executable) = chromium() else {
        return;
    };
    let directory = TestDirectory::new();
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_millis(),
    )
    .expect("time fits");
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/browser-live",
        "tenant-live",
        "workspace-live",
        "run-live",
    )
    .expect("identity")
    .bind_verified_credential(now_ms + 300_000)
    .expect("credential");
    let keys = MemoryBrowserProfileKeyProvider::try_new([(
        ("tenant-live", "workspace-live"),
        BrowserProfileKeyReference::new("keyref_browser_live_0123456789abcdef").expect("key"),
    )])
    .expect("keys");
    let broker = BrowserBroker::new(
        launcher(executable),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        keys,
        SystemClock,
        Arc::new(MemoryBrowserAuditSink::new()),
        Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("leases")),
        BrowserLimits::default(),
    );

    let started = broker
        .handle(
            &owner,
            &BrowserRequest::from_json(br#"{"operation":"start_blank_page"}"#).expect("request"),
            &CancellationToken::new(),
        )
        .expect("real chromium blank page");
    let BrowserResponse::SessionStarted { session_id, page } = started else {
        panic!("unexpected response");
    };
    assert_eq!(page.url(), "about:blank");
    assert!(page.title().len() <= 256);

    let profile = fs::read_dir(&directory.0)
        .expect("profile root")
        .map(|entry| entry.expect("entry").path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("bprof_"))
        })
        .expect("profile directory");
    assert_eq!(
        fs::metadata(&profile)
            .expect("profile")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(
        !profile.join("DevToolsActivePort").exists(),
        "pipe mode must not publish a DevTools port"
    );

    let stop = BrowserRequest::from_json(
        format!(
            r#"{{"operation":"stop_session","session_id":"{}"}}"#,
            session_id.as_str()
        )
        .as_bytes(),
    )
    .expect("stop request");
    broker
        .handle(&owner, &stop, &CancellationToken::new())
        .expect("stop real chromium");
    assert!(
        fs::read_dir(&profile).expect("retained profile").count() > 0,
        "profile state persists independently of the browser process"
    );
}

#[test]
fn real_chromium_process_has_no_listening_socket_inherited_env_or_survivors() {
    let Some(executable) = chromium() else {
        return;
    };
    let directory = TestDirectory::new();
    let profile = directory.0.join("bprof_0123456789abcdef0123456789abcdef");
    fs::create_dir(&profile).expect("profile");
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).expect("mode");
    let spec = LaunchSpec::new(&profile, closed_bridge(), &PIN).expect("launch spec");
    let mut process = launcher(executable)
        .launch(&spec, &CancellationToken::new())
        .expect("launch chromium");

    let page = process
        .page_metadata(&CancellationToken::new())
        .expect("blank page metadata");
    assert_eq!(page.url(), "about:blank");
    let pid = process.process_id().expect("live browser pid");
    linux::assert_isolated_process_group(pid, &profile);

    process.terminate().expect("terminate");
    assert!(process.process_id().is_none());
    linux::assert_process_group_gone(pid);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{collections::BTreeMap, fs, path::Path, thread, time::Duration};

    const ALLOWED_ENVIRONMENT: [&str; 4] = ["HOME", "PATH", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"];

    /// Live (non-zombie) processes in `group`. Killed helpers reparented to a
    /// non-reaping init, as in containers, linger as zombies but cannot run.
    fn group_members(group: u32) -> Vec<u32> {
        fs::read_dir("/proc")
            .expect("/proc")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| {
                fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|stat| {
                        let mut fields = stat[stat.rfind(')')? + 2..].split_whitespace();
                        let state = fields.next()?;
                        let pgrp = fields.nth(1)?.parse::<u32>().ok()?;
                        Some(state != "Z" && pgrp == group)
                    })
                    == Some(true)
            })
            .collect()
    }

    /// Maps each socket inode in the kernel network tables to its table,
    /// local address, remote address, and state for diagnostics.
    fn network_sockets() -> BTreeMap<String, String> {
        let mut sockets = BTreeMap::new();
        for table in [
            "/proc/net/tcp",
            "/proc/net/tcp6",
            "/proc/net/udp",
            "/proc/net/udp6",
        ] {
            let Ok(contents) = fs::read_to_string(table) else {
                continue;
            };
            for line in contents.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if let (Some(local), Some(remote), Some(state), Some(inode)) =
                    (fields.get(1), fields.get(2), fields.get(3), fields.get(9))
                {
                    sockets.insert(
                        (*inode).to_owned(),
                        format!("{table} local={local} remote={remote} state={state}"),
                    );
                }
            }
        }
        sockets
    }

    pub(super) fn assert_isolated_process_group(pid: u32, profile: &Path) {
        let members = group_members(pid);
        assert!(
            members.contains(&pid),
            "browser leads its own process group"
        );
        let sockets = network_sockets();
        for member in &members {
            let Ok(descriptors) = fs::read_dir(format!("/proc/{member}/fd")) else {
                continue;
            };
            for descriptor in descriptors.flatten() {
                let Ok(target) = fs::read_link(descriptor.path()) else {
                    continue;
                };
                let target = target.to_string_lossy();
                if let Some(inode) = target
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    assert!(
                        !sockets.contains_key(inode),
                        "browser process {member} owns a network socket: {}",
                        sockets[inode]
                    );
                }
            }
            if let Ok(cmdline) = fs::read(format!("/proc/{member}/cmdline")) {
                let cmdline = String::from_utf8_lossy(&cmdline);
                assert!(!cmdline.contains("--remote-debugging-port"));
                assert!(!cmdline.contains("--no-sandbox"));
            }
        }
        let environ = fs::read(format!("/proc/{pid}/environ")).expect("browser environ");
        for entry in environ.split(|byte| *byte == 0).filter(|e| !e.is_empty()) {
            let entry = String::from_utf8_lossy(entry);
            let (name, value) = entry.split_once('=').expect("environment entry");
            assert!(
                ALLOWED_ENVIRONMENT.contains(&name)
                    || name.starts_with("CHROME_")
                    || name == "GOOGLE_CRASHPAD_PIPE_NAME",
                "browser inherited unexpected environment variable {name}"
            );
            if ALLOWED_ENVIRONMENT.contains(&name) && name != "PATH" {
                assert!(Path::new(value).starts_with(profile));
            }
        }
    }

    pub(super) fn assert_process_group_gone(pid: u32) {
        for _attempt in 0..50 {
            if group_members(pid).is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("browser process group survived termination");
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    use std::path::Path;

    pub(super) fn assert_isolated_process_group(_pid: u32, _profile: &Path) {}

    pub(super) fn assert_process_group_gone(_pid: u32) {}
}

#[test]
fn chromium_launcher_rejects_untrusted_configuration() {
    assert!(ChromiumLauncher::new(PathBuf::from("chromium"), Duration::from_secs(5)).is_err());
    assert!(
        ChromiumLauncher::new(
            PathBuf::from("/nonexistent/chromium"),
            Duration::from_secs(5)
        )
        .is_err()
    );
    assert!(ChromiumLauncher::new(PathBuf::from("/bin/sh"), Duration::ZERO).is_err());
    assert!(ChromiumLauncher::new(PathBuf::from("/bin/sh"), Duration::from_secs(600)).is_err());
    assert!(LaunchSpec::new(Path::new("relative/profile"), closed_bridge(), &PIN).is_err());
    assert!(LaunchSpec::new(Path::new("/tmp/not-a-profile"), closed_bridge(), &PIN).is_err());
    let directory = TestDirectory::new();
    let profile = directory.0.join("bprof_0123456789abcdef0123456789abcdef");
    fs::create_dir(&profile).expect("profile");
    let remote = "10.0.0.1:3128".parse().expect("address");
    assert!(LaunchSpec::new(&profile, remote, &PIN).is_err());
    assert!(LaunchSpec::new(&profile, "127.0.0.1:0".parse().expect("address"), &PIN).is_err());
    assert!(LaunchSpec::new(&profile, closed_bridge(), "not-a-pin").is_err());
    assert!(LaunchSpec::new(&profile, closed_bridge(), &format!("{},x", &PIN[..42])).is_err());
}

/// Sign-in fixture rendered by real Chromium. It carries secrets in a
/// password value, a token-valued text field, a hidden CSRF input, visible
/// cookie text, an `aria-hidden` subtree, and a reset-link query string.
#[cfg(feature = "test-fixtures")]
const SIGN_IN_FIXTURE: &str = r#"<!doctype html>
<html><head><title>Tahiti fixture</title></head><body>
<main>
<h1>Sign in</h1>
<form aria-label="Login">
<label>Email <input type="email" value="user@example.test"></label>
<label>Password <input type="password" value="hunter2-super-secret-value"></label>
<input type="hidden" name="csrf" value="csrf-9f8e7d6c5b4a39281706f5e4d3c2b1a0">
<label>API token <input type="text" value="sk-live-4f3c2a1b9e8d7c6b5a4f3e2d1c0b9a8f"></label>
<button type="button">Sign in</button>
</form>
<p>Session cookie: sid=AbCdEf0123456789AbCdEf0123456789</p>
<div aria-hidden="true">ghp_0123456789abcdefABCDEF0123456789abcd</div>
<div style="display:none">hidden-csrf-9f8e7d6c5b4a39281706f5e4d3c2b1a0</div>
<a href="https://example.test/reset?token=resettoken0123456789abcdef0123">Forgot password</a>
</main>
</body></html>"#;

#[cfg(feature = "test-fixtures")]
fn find<'a>(
    node: &'a tahiti_browser::SnapshotNode,
    role: &str,
    name: &str,
) -> Option<&'a tahiti_browser::SnapshotNode> {
    if node.role() == role && node.name() == name {
        return Some(node);
    }
    node.children()
        .iter()
        .find_map(|child| find(child, role, name))
}

#[cfg(feature = "test-fixtures")]
type LiveBroker = BrowserBroker<
    ChromiumLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    SystemClock,
>;

/// Real-Chromium broker with one active sandbox lease for the live owner.
#[cfg(feature = "test-fixtures")]
fn leased_live_broker(
    executable: PathBuf,
    directory: &TestDirectory,
) -> (
    LiveBroker,
    tahiti_auth::AuthorizationContext,
    tahiti_manager::LeaseTarget,
) {
    use tahiti_manager::{LeaseRequest, LeaseTarget};

    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/browser-snapshot",
        "tenant-live",
        "workspace-live",
        "run-live",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX / 2)
    .expect("credential");
    let keys = MemoryBrowserProfileKeyProvider::try_new([(
        ("tenant-live", "workspace-live"),
        BrowserProfileKeyReference::new("keyref_browser_live_0123456789abcdef").expect("key"),
    )])
    .expect("keys");
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("leases"));
    leases
        .acquire(
            &owner,
            &LeaseRequest::new("lease-live", "sandbox-live", 300_000).expect("lease request"),
        )
        .expect("lease");
    let lease = LeaseTarget::new("lease-live", "sandbox-live").expect("target");
    let broker = BrowserBroker::new(
        launcher(executable),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        keys,
        SystemClock,
        Arc::new(MemoryBrowserAuditSink::new()),
        leases,
        BrowserLimits::default(),
    );
    (broker, owner, lease)
}

#[cfg(feature = "test-fixtures")]
#[test]
fn real_chromium_snapshot_exposes_roles_and_never_renders_secrets() {
    let Some(executable) = chromium() else {
        return;
    };
    let directory = TestDirectory::new();
    let (broker, owner, lease) = leased_live_broker(executable, &directory);
    let (session_id, _page) = broker
        .start_blank_page(&owner, &CancellationToken::new())
        .expect("start");
    broker
        .load_fixture_document(
            &owner,
            &session_id,
            SIGN_IN_FIXTURE,
            &CancellationToken::new(),
        )
        .expect("load fixture page");

    let snapshot = broker
        .accessibility_snapshot(&owner, &session_id, &lease, &CancellationToken::new())
        .expect("real snapshot");
    let root = snapshot.root();
    assert_eq!(root.role(), "RootWebArea");
    assert_eq!(root.name(), "Tahiti fixture");
    let main = find(root, "main", "").expect("main landmark");
    assert!(find(main, "heading", "Sign in").is_some());
    let form = find(main, "form", "Login").expect("form inside main");
    for field in ["Email", "Password", "API token"] {
        let textbox = find(form, "textbox", field).expect("labelled textbox");
        assert!(textbox.has_value());
        assert!(
            textbox.children().is_empty(),
            "field contents never rendered"
        );
        assert!(textbox.element_id().is_some());
    }
    let button = find(form, "button", "Sign in").expect("button inside form");
    let button_id = button.element_id().expect("button id").clone();
    assert!(find(main, "link", "Forgot password").is_some());

    let rendered = serde_json::to_string(&snapshot).expect("serialize");
    for secret in [
        "hunter2-super-secret-value",
        "sk-live-4f3c2a1b9e8d7c6b5a4f3e2d1c0b9a8f",
        "AbCdEf0123456789AbCdEf0123456789",
        "ghp_0123456789abcdefABCDEF0123456789abcd",
        "csrf-9f8e7d6c5b4a39281706f5e4d3c2b1a0",
        "user@example.test",
        "resettoken0123456789abcdef0123",
        "https://",
        "data:",
    ] {
        assert!(!rendered.contains(secret), "real snapshot leaked {secret}");
    }

    let resolved = broker
        .resolve_element(
            &owner,
            &session_id,
            &lease,
            &button_id,
            &CancellationToken::new(),
        )
        .expect("resolve on unchanged page");
    assert_eq!(resolved.role(), "button");

    broker
        .load_fixture_document(
            &owner,
            &session_id,
            "<!doctype html><title>Next</title><p>next page</p>",
            &CancellationToken::new(),
        )
        .expect("load second page");
    let error = broker
        .resolve_element(
            &owner,
            &session_id,
            &lease,
            &button_id,
            &CancellationToken::new(),
        )
        .expect_err("element from previous document");
    assert_eq!(
        error.code(),
        tahiti_browser::BrowserErrorCode::ElementExpired
    );
}
