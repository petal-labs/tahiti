//! The DG-03 browser overhead benchmark (ADR-032). The Phase 6 gate runs it
//! on the local directory profile store, and the profile-storage benchmark
//! (#108) runs it on Kata with the profile on an encrypted volume or tmpfs.
//! Both print the same `phase6-overhead` lines.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use rustls::RootCertStore;
use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    AccessibilitySnapshot, AutofillField, BrowserBroker, BrowserLauncher, BrowserLimits,
    BrowserProfileKeyReference, BrowserRequest, BrowserResponse, ChromiumLauncher, LaunchSpec,
    LocalBrowserProfileStore, MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider,
    SnapshotNode,
};
use tahiti_driver::CancellationToken;
use tahiti_egress::ProxyOptions;
use tahiti_manager::{LeaseManager, MemoryStateStore, SystemClock};
use tokio::runtime::Runtime;

use super::{
    BrowserMemory, Live, LocalConnector, ProfileRoot, Site, browser_memory, directory_bytes, find,
    local_site_policy,
};

pub const USERNAME_GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
pub const PASSWORD_GRANT: &str = "grant_fedcba9876543210fedcba9876543210";

/// A live harness on `profile_root`, against a site that accepts sessions
/// issued under `site_key`.
pub fn start_live_on(
    runtime: &Runtime,
    executable: PathBuf,
    profile_root: ProfileRoot,
    site_key: Option<[u8; 32]>,
) -> (Site, Live) {
    let site = runtime.block_on(async {
        match site_key {
            Some(key) => Site::start_with_key(key).await,
            None => Site::start().await,
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start_on(
        runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
        profile_root,
    );
    (site, live)
}

/// Signs the agent's session in with the broker-held credential.
pub fn sign_in(live: &Live) {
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

pub fn signed_in(snapshot: &AccessibilitySnapshot) -> bool {
    find(snapshot.root(), "heading", "Signed in as ada").is_some()
}

/// The broker profile directories, by name.
pub fn profiles(root: &Path) -> Vec<PathBuf> {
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

/// `runs` from `TAHITI_BENCH_RUNS`, bounded.
pub fn bench_runs() -> usize {
    std::env::var("TAHITI_BENCH_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10)
        .clamp(3, 200)
}

/// Prints one gate measurement line and returns the p50 and p95.
pub fn report(metric: &str, samples: &mut [Duration]) -> (Duration, Duration) {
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

/// What the ceilings apply to.
pub struct Overhead {
    pub runs: usize,
    pub bare_p95: Duration,
    pub cold_p95: Duration,
    pub warm_p95: Duration,
    pub snapshot_p50: Duration,
    pub action_p50: Duration,
    pub idle_kib: u64,
    pub profile_kib: u64,
    pub retained: usize,
}

impl Overhead {
    /// Loose ceilings: they catch gross regressions, not tuning noise.
    pub fn assert_bounded(&self) {
        const CEILING: Duration = Duration::from_secs(15);
        const MAX_IDLE_MEMORY_KIB: u64 = 1536 * 1024;
        const MAX_PROFILE_KIB: u64 = 256 * 1024;
        assert!(self.bare_p95 < CEILING && self.cold_p95 < CEILING && self.warm_p95 < CEILING);
        assert!(
            self.snapshot_p50 < Duration::from_secs(2),
            "snapshot latency"
        );
        assert!(self.action_p50 < Duration::from_secs(5), "action latency");
        assert!(
            self.idle_kib > 0 && self.idle_kib < MAX_IDLE_MEMORY_KIB,
            "idle browser memory {} KiB",
            self.idle_kib
        );
        assert!(self.profile_kib < MAX_PROFILE_KIB, "profile growth");
        assert_eq!(self.retained, self.runs, "every restart kept the login");
    }
}

/// Runs every DG-03 measurement and prints one `phase6-overhead` line per
/// metric. `bench_root` must be an empty directory: its profiles must not
/// exist yet, or the cold starts would be warm. The authenticated session
/// keeps its profile in `live_root`.
#[allow(clippy::too_many_lines)]
pub fn measure(
    executable: &Path,
    bench_root: &Path,
    live_root: ProfileRoot,
    runs: usize,
) -> Overhead {
    let bare_root = bench_root.join("bare");
    let broker_root = bench_root.join("broker");
    fs::create_dir(&bare_root).expect("a fresh bare root");
    fs::create_dir(&broker_root).expect("a fresh broker root");

    let mut bare = bare_launches(executable, &bare_root, runs);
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
        ChromiumLauncher::new(executable.to_path_buf(), Duration::from_secs(30)).expect("launcher"),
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
    let (_site, live) = start_live_on(&runtime, executable.to_path_buf(), live_root, None);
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

    Overhead {
        runs,
        bare_p95,
        cold_p95,
        warm_p95,
        snapshot_p50,
        action_p50,
        idle_kib,
        profile_kib: grown / 1024,
        retained,
    }
}
