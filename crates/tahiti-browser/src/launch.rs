use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use tahiti_driver::CancellationToken;

use sha2::{Digest, Sha256};

use crate::{
    AutofillField, BrowserError, DownloadBlock, DownloadEvent, DownloadGate, NavigationUrl,
    PageMetadata, RawAccessibilityTree, model::valid_profile_id, navigation::NavigationPolicy,
};

/// Fixed, non-inherited search path for Chromium wrapper scripts.
const BROWSER_PATH: &str = "/usr/bin:/bin";
/// Base64 SHA-256 digests are always 44 characters.
const PIN_BYTES: usize = 44;
const MAX_FAKE_REDIRECTS: usize = 10;

/// Exact Chromium invocation chosen by the broker; never caller-supplied.
#[derive(Clone, Eq, PartialEq)]
pub struct LaunchSpec {
    profile_dir: PathBuf,
    arguments: Vec<String>,
    environment: Vec<(String, String)>,
    proxy_credentials: Option<(String, String)>,
}

impl LaunchSpec {
    /// Builds the hardened launch for one mounted profile directory.
    ///
    /// CDP is available only over the inherited `--remote-debugging-pipe`
    /// descriptors, so no TCP or Unix `DevTools` listener exists. The browser's
    /// own sandbox stays enabled and the environment is a fixed allowlist.
    /// All browser traffic, including loopback, QUIC, and `WebRTC` UDP, goes
    /// to the session's loopback egress bridge, which reaches only the egress
    /// proxy. Chromium trusts exactly the bridge's session authority, pinned by
    /// `authority_pin`, and new windows are blocked.
    ///
    /// # Errors
    ///
    /// Rejects relative, non-UTF-8, or non-profile directories, a non-loopback
    /// bridge address, and malformed pins.
    pub fn new(
        profile_dir: &Path,
        bridge: SocketAddr,
        authority_pin: &str,
    ) -> Result<Self, BrowserError> {
        let pinned = authority_pin.len() == PIN_BYTES
            && authority_pin
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
        if !bridge.ip().is_loopback() || !bridge.is_ipv4() || bridge.port() == 0 || !pinned {
            return Err(BrowserError::invalid_request());
        }
        let named = profile_dir
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(valid_profile_id);
        let Some(profile) = profile_dir.to_str() else {
            return Err(BrowserError::invalid_request());
        };
        if !profile_dir.is_absolute() || !named || !profile_dir.is_dir() {
            return Err(BrowserError::invalid_request());
        }
        let arguments = [
            "--headless=new",
            "--remote-debugging-pipe",
            &format!("--user-data-dir={profile}"),
            &format!("--proxy-server=http://{bridge}"),
            "--proxy-bypass-list=<-loopback>",
            &format!("--ignore-certificate-errors-spki-list={authority_pin}"),
            "--block-new-web-contents",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-breakpad",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
            "--metrics-recording-only",
            "--password-store=basic",
            "--use-mock-keychain",
            "about:blank",
        ]
        .map(str::to_owned)
        .to_vec();
        let environment = vec![
            ("HOME".to_owned(), profile.to_owned()),
            ("PATH".to_owned(), BROWSER_PATH.to_owned()),
            ("XDG_CACHE_HOME".to_owned(), format!("{profile}/.cache")),
            ("XDG_CONFIG_HOME".to_owned(), format!("{profile}/.config")),
        ];
        Ok(Self {
            profile_dir: profile_dir.to_path_buf(),
            arguments,
            environment,
            proxy_credentials: None,
        })
    }

    /// Credentials the browser answers the bridge's proxy challenge with.
    /// They are never placed in arguments or the environment.
    #[must_use]
    pub(crate) fn with_proxy_credentials(mut self, username: &str, password: &str) -> Self {
        self.proxy_credentials = Some((username.to_owned(), password.to_owned()));
        self
    }

    pub(crate) fn proxy_credentials(&self) -> Option<(&str, &str)> {
        self.proxy_credentials
            .as_ref()
            .map(|(username, password)| (username.as_str(), password.as_str()))
    }

    #[must_use]
    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    #[must_use]
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// Complete child environment, sorted by name; nothing is inherited.
    #[must_use]
    pub fn environment(&self) -> &[(String, String)] {
        &self.environment
    }
}

impl fmt::Debug for LaunchSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LaunchSpec { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserProcessError;

impl fmt::Display for BrowserProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser process operation failed")
    }
}

impl Error for BrowserProcessError {}

/// Outcome of a browser action the broker classifies into stable errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserActionError {
    /// A main-frame navigation left the navigation's origin, or was refused.
    NavigationDenied,
    /// The navigation could not complete (network, egress, or timeout).
    NavigationFailed,
    /// The element no longer exists in the page.
    ElementStale,
    /// The element cannot perform this action (for example, a missing option).
    NotActionable,
    /// The browser failed; the action may or may not have happened.
    Unavailable,
}

impl fmt::Display for BrowserActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser action failed")
    }
}

impl Error for BrowserActionError {}

/// What an action did beyond its own effect.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ActionReport {
    popups_blocked: usize,
}

impl ActionReport {
    #[must_use]
    pub const fn new(popups_blocked: usize) -> Self {
        Self { popups_blocked }
    }

    /// New windows the page tried to open, all of which were closed.
    #[must_use]
    pub const fn popups_blocked(&self) -> usize {
        self.popups_blocked
    }
}

/// One broker-owned browser process. Dropping it must terminate the process.
pub trait BrowserProcess: Send {
    /// Reads bounded metadata for the browser's current page.
    ///
    /// # Errors
    ///
    /// Fails on timeout, cancellation, protocol errors, or process exit.
    fn page_metadata(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserProcessError>;

    /// Reads the current page's accessibility tree and its document identity.
    ///
    /// The tree is untrusted page-derived data; the broker parses and redacts it.
    ///
    /// # Errors
    ///
    /// Fails on timeout, cancellation, protocol errors, oversized replies, or a
    /// document change while the tree was being read.
    fn accessibility_tree(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<RawAccessibilityTree, BrowserProcessError>;

    /// Returns an identifier that changes whenever the page's document changes.
    ///
    /// # Errors
    ///
    /// Fails on timeout, cancellation, protocol errors, or process exit.
    fn document_id(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserProcessError>;

    /// Loads a trusted, broker-supplied fixture document for contract tests.
    ///
    /// # Errors
    ///
    /// Fails if the document cannot be loaded and settled.
    #[cfg(feature = "test-fixtures")]
    fn load_fixture_document(
        &mut self,
        html: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError>;

    /// Navigates the page to `url`, keeping main-frame documents in its origin.
    ///
    /// # Errors
    ///
    /// Classifies policy refusals, network failures, and browser failures.
    fn navigate(
        &mut self,
        url: &NavigationUrl,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError>;

    /// Clicks the centre of a DOM node with a trusted mouse event.
    ///
    /// # Errors
    ///
    /// Stale nodes, denied navigations, and browser failures are classified.
    fn click(
        &mut self,
        backend_node_id: i64,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError>;

    /// Replaces the contents of an editable node with `text`.
    ///
    /// # Errors
    ///
    /// Stale nodes and browser failures are classified.
    fn type_text(
        &mut self,
        backend_node_id: i64,
        text: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError>;

    /// Selects the option whose label is `label` in a select element.
    ///
    /// # Errors
    ///
    /// Missing or disabled options are `NotActionable`.
    fn select_option(
        &mut self,
        backend_node_id: i64,
        label: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError>;

    /// Types a broker-resolved secret into an input of `field`'s kind.
    ///
    /// Implementations must not log, store, or return `secret`.
    ///
    /// # Errors
    ///
    /// Elements of another kind are `NotActionable`.
    fn fill_secret(
        &mut self,
        backend_node_id: i64,
        field: AutofillField,
        secret: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError>;

    /// Points downloads at the session's private directory under `gate`, or
    /// denies them outright with `None`. Must be called before any page loads.
    ///
    /// # Errors
    ///
    /// Fails if the browser cannot apply the download behavior.
    fn configure_downloads(
        &mut self,
        gate: Option<&DownloadGate>,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError>;

    /// Returns and clears the download events observed so far.
    fn take_download_events(&mut self, cancellation: &CancellationToken) -> Vec<DownloadEvent>;

    /// Stops the process and every child it started.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if termination cannot be confirmed.
    fn terminate(&mut self) -> Result<(), BrowserProcessError>;

    /// Operating-system process ID while the process is running.
    fn process_id(&self) -> Option<u32>;
}

pub trait BrowserLauncher: Send + Sync {
    /// Starts one isolated browser process for `spec`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error and leaves no process running on failure.
    fn launch(
        &self,
        spec: &LaunchSpec,
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn BrowserProcess>, BrowserProcessError>;
}

#[derive(Clone)]
enum FakeMode {
    Healthy,
    FailLaunch,
    FailMetadata,
    Page(String, String),
}

struct FakePage {
    document_id: String,
    url: String,
    tree: Value,
    policy: Option<NavigationPolicy>,
    navigations: u64,
}

impl FakePage {
    fn load(&mut self, url: &str) {
        self.navigations += 1;
        self.document_id = format!("doc-{}", self.navigations);
        url.clone_into(&mut self.url);
    }
}

/// A successful action the fake browser performed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FakeAction {
    Navigate(String),
    Click(i64),
    Type(i64, String),
    Select(i64, String),
    /// A secret fill, recorded as the SHA-256 of the value, never the value.
    Fill(i64, String),
}

/// What clicking a fake element does.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FakeClickEffect {
    /// Starts a main-frame navigation to the URL.
    Navigate(String),
    /// Tries to open a new window.
    Popup,
    /// Starts a download of `bytes` from `url`.
    Download {
        guid: String,
        url: String,
        bytes: Vec<u8>,
    },
    /// Starts a download from `url` that breaks off after `bytes`.
    InterruptedDownload {
        guid: String,
        url: String,
        bytes: Vec<u8>,
    },
    /// Completes a "download" that is a symbolic link to `target`.
    SymlinkDownload {
        guid: String,
        url: String,
        target: PathBuf,
    },
}

#[derive(Default)]
struct FakeBehavior {
    redirects: BTreeMap<String, String>,
    denied: BTreeSet<String>,
    failed: BTreeSet<String>,
    clicks: BTreeMap<i64, FakeClickEffect>,
    rejected_options: BTreeSet<String>,
    field_kinds: BTreeMap<i64, String>,
    actions: Vec<FakeAction>,
}

struct FakeState {
    mode: Mutex<FakeMode>,
    page: Mutex<FakePage>,
    snapshot_failing: AtomicBool,
    actions_failing: AtomicBool,
    behavior: Mutex<FakeBehavior>,
    specs: Mutex<Vec<LaunchSpec>>,
    download_configurations: Mutex<Vec<Option<DownloadGate>>>,
    launches: AtomicUsize,
    live: Arc<AtomicUsize>,
}

/// Deterministic launcher for broker contract and fault tests.
#[derive(Clone)]
pub struct FakeBrowserLauncher {
    state: Arc<FakeState>,
}

impl FakeBrowserLauncher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(FakeState {
                mode: Mutex::new(FakeMode::Healthy),
                page: Mutex::new(FakePage {
                    document_id: "doc-initial".to_owned(),
                    url: "about:blank".to_owned(),
                    policy: None,
                    navigations: 0,
                    tree: json!([{
                        "nodeId": "1",
                        "role": {"type": "role", "value": "RootWebArea"},
                        "name": {"type": "computedString", "value": ""},
                        "childIds": [],
                        "backendDOMNodeId": 1,
                    }]),
                }),
                snapshot_failing: AtomicBool::new(false),
                actions_failing: AtomicBool::new(false),
                behavior: Mutex::new(FakeBehavior::default()),
                download_configurations: Mutex::new(Vec::new()),
                specs: Mutex::new(Vec::new()),
                launches: AtomicUsize::new(0),
                live: Arc::new(AtomicUsize::new(0)),
            }),
        }
    }

    pub fn fail_launch(&self) {
        self.set_mode(FakeMode::FailLaunch);
    }

    pub fn fail_metadata(&self) {
        self.set_mode(FakeMode::FailMetadata);
    }

    /// Makes later launches report a page other than the blank start page.
    pub fn return_page(&self, url: &str, title: &str) {
        self.set_mode(FakeMode::Page(url.to_owned(), title.to_owned()));
    }

    /// Makes accessibility reads fail for every live and future process.
    pub fn fail_snapshots(&self) {
        self.state.snapshot_failing.store(true, Ordering::Release);
    }

    /// Replaces the CDP-shaped node list every process reports.
    pub fn set_accessibility_tree(&self, tree: Value) {
        if let Ok(mut page) = self.state.page.lock() {
            page.tree = tree;
        }
    }

    /// Simulates a navigation: every process reports a new document identity.
    pub fn change_document(&self, document_id: &str) {
        if let Ok(mut page) = self.state.page.lock() {
            document_id.clone_into(&mut page.document_id);
        }
    }

    /// Makes later navigations to `from` redirect to `to`.
    pub fn redirect(&self, from: &str, to: &str) {
        self.behave(|behavior| {
            behavior.redirects.insert(from.to_owned(), to.to_owned());
        });
    }

    /// Makes the egress path refuse `url`.
    pub fn deny_navigation(&self, url: &str) {
        self.behave(|behavior| {
            behavior.denied.insert(url.to_owned());
        });
    }

    /// Makes navigations to `url` fail as unreachable.
    pub fn fail_navigation(&self, url: &str) {
        self.behave(|behavior| {
            behavior.failed.insert(url.to_owned());
        });
    }

    /// Sets what clicking the node with `backend_node_id` does.
    pub fn on_click(&self, backend_node_id: i64, effect: FakeClickEffect) {
        self.behave(|behavior| {
            behavior.clicks.insert(backend_node_id, effect);
        });
    }

    /// Makes selecting an option labelled `label` fail.
    pub fn reject_option(&self, label: &str) {
        self.behave(|behavior| {
            behavior.rejected_options.insert(label.to_owned());
        });
    }

    /// Sets the `<input type>` the node with `backend_node_id` reports.
    pub fn set_field_kind(&self, backend_node_id: i64, input_type: &str) {
        self.behave(|behavior| {
            behavior
                .field_kinds
                .insert(backend_node_id, input_type.to_owned());
        });
    }

    /// Sets the URL the current page reports, keeping its document.
    pub fn set_page_url(&self, url: &str) {
        if let Ok(mut page) = self.state.page.lock() {
            url.clone_into(&mut page.url);
        }
    }

    /// Makes every later action fail with an unknown outcome.
    pub fn fail_actions(&self) {
        self.state.actions_failing.store(true, Ordering::Release);
    }

    /// Every download configuration a fake browser received, in order.
    #[must_use]
    pub fn download_configurations(&self) -> Vec<Option<DownloadGate>> {
        self.state
            .download_configurations
            .lock()
            .map_or_else(|_error| Vec::new(), |configurations| configurations.clone())
    }

    /// Every action the fake browser performed successfully, in order.
    #[must_use]
    pub fn actions(&self) -> Vec<FakeAction> {
        self.state
            .behavior
            .lock()
            .map_or_else(|_error| Vec::new(), |behavior| behavior.actions.clone())
    }

    pub fn recover(&self) {
        self.set_mode(FakeMode::Healthy);
        self.state.snapshot_failing.store(false, Ordering::Release);
        self.state.actions_failing.store(false, Ordering::Release);
    }

    fn behave(&self, change: impl FnOnce(&mut FakeBehavior)) {
        if let Ok(mut behavior) = self.state.behavior.lock() {
            change(&mut behavior);
        }
    }

    #[must_use]
    pub fn launches(&self) -> usize {
        self.state.launches.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn live_processes(&self) -> usize {
        self.state.live.load(Ordering::Acquire)
    }

    /// Returns every launch specification attempted, in order.
    #[must_use]
    pub fn specs(&self) -> Vec<LaunchSpec> {
        self.state
            .specs
            .lock()
            .map_or_else(|_error| Vec::new(), |specs| specs.clone())
    }

    fn set_mode(&self, mode: FakeMode) {
        if let Ok(mut current) = self.state.mode.lock() {
            *current = mode;
        }
    }
}

impl Default for FakeBrowserLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for FakeBrowserLauncher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FakeBrowserLauncher { redacted: true }")
    }
}

impl BrowserLauncher for FakeBrowserLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn BrowserProcess>, BrowserProcessError> {
        if cancellation.is_cancelled() {
            return Err(BrowserProcessError);
        }
        let mode = self
            .state
            .mode
            .lock()
            .map_err(|_error| BrowserProcessError)?
            .clone();
        self.state
            .specs
            .lock()
            .map_err(|_error| BrowserProcessError)?
            .push(spec.clone());
        self.state.launches.fetch_add(1, Ordering::AcqRel);
        if matches!(mode, FakeMode::FailLaunch) {
            return Err(BrowserProcessError);
        }
        self.state.live.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(FakeBrowserProcess {
            mode,
            state: self.state.clone(),
            live: Some(self.state.live.clone()),
            gate: None,
            download_events: Vec::new(),
        }))
    }
}

struct FakeBrowserProcess {
    mode: FakeMode,
    state: Arc<FakeState>,
    live: Option<Arc<AtomicUsize>>,
    gate: Option<DownloadGate>,
    download_events: Vec<DownloadEvent>,
}

impl FakeBrowserProcess {
    /// Simulates Chromium's download behavior under the configured gate:
    /// nothing at all when denied, origin refusal before any byte, and a
    /// partial file left behind for over-size or interrupted transfers.
    fn simulate_download(&mut self, effect: &FakeClickEffect) {
        let Some(gate) = self.gate.clone() else {
            return;
        };
        let (guid, url) = match effect {
            FakeClickEffect::Download { guid, url, .. }
            | FakeClickEffect::InterruptedDownload { guid, url, .. }
            | FakeClickEffect::SymlinkDownload { guid, url, .. } => (guid.clone(), url.clone()),
            FakeClickEffect::Navigate(_) | FakeClickEffect::Popup => return,
        };
        let origin = DownloadGate::origin_of(&url);
        self.download_events.push(DownloadEvent::Started {
            guid: guid.clone(),
            origin: origin.clone(),
        });
        if !gate.admits(origin.as_deref()) {
            self.download_events.push(DownloadEvent::Blocked {
                guid,
                reason: DownloadBlock::UnapprovedOrigin,
            });
            return;
        }
        let directory = gate.directory();
        let partial = directory.join(format!("{guid}.crdownload"));
        let event = match effect {
            FakeClickEffect::Download { bytes, .. } if bytes.len() as u64 > gate.max_bytes() => {
                let cut = usize::try_from(gate.max_bytes() + 1).unwrap_or(bytes.len());
                let _written = std::fs::write(&partial, &bytes[..cut.min(bytes.len())]);
                DownloadEvent::Blocked {
                    guid,
                    reason: DownloadBlock::TooLarge,
                }
            }
            FakeClickEffect::Download { bytes, .. } => {
                let _written = std::fs::write(directory.join(&guid), bytes);
                DownloadEvent::Completed { guid }
            }
            FakeClickEffect::InterruptedDownload { bytes, .. } => {
                let _written = std::fs::write(&partial, bytes);
                DownloadEvent::Blocked {
                    guid,
                    reason: DownloadBlock::Interrupted,
                }
            }
            FakeClickEffect::SymlinkDownload { target, .. } => {
                let _linked = std::os::unix::fs::symlink(target, directory.join(&guid));
                DownloadEvent::Completed { guid }
            }
            FakeClickEffect::Navigate(_) | FakeClickEffect::Popup => return,
        };
        self.download_events.push(event);
    }

    fn available(&self, cancellation: &CancellationToken) -> Result<(), BrowserProcessError> {
        if cancellation.is_cancelled() || self.live.is_none() {
            return Err(BrowserProcessError);
        }
        Ok(())
    }

    /// Runs one action against the fake page and behavior tables.
    fn act(
        &self,
        cancellation: &CancellationToken,
        action: impl FnOnce(
            &mut FakePage,
            &mut FakeBehavior,
        ) -> Result<ActionReport, BrowserActionError>,
    ) -> Result<ActionReport, BrowserActionError> {
        if self.available(cancellation).is_err()
            || self.state.actions_failing.load(Ordering::Acquire)
        {
            return Err(BrowserActionError::Unavailable);
        }
        let mut page = self
            .state
            .page
            .lock()
            .map_err(|_error| BrowserActionError::Unavailable)?;
        let mut behavior = self
            .state
            .behavior
            .lock()
            .map_err(|_error| BrowserActionError::Unavailable)?;
        action(&mut page, &mut behavior)
    }
}

/// Follows the fake redirect table under the navigation's same-origin policy.
fn fake_load(
    page: &mut FakePage,
    behavior: &FakeBehavior,
    policy: &NavigationPolicy,
    start: &str,
) -> Result<(), BrowserActionError> {
    let mut current = start.to_owned();
    for _hop in 0..=MAX_FAKE_REDIRECTS {
        if !policy.permits(&current) || behavior.denied.contains(&current) {
            return Err(BrowserActionError::NavigationDenied);
        }
        if behavior.failed.contains(&current) {
            return Err(BrowserActionError::NavigationFailed);
        }
        let Some(next) = behavior.redirects.get(&current) else {
            page.load(&current);
            return Ok(());
        };
        next.clone_into(&mut current);
    }
    Err(BrowserActionError::NavigationFailed)
}

impl BrowserProcess for FakeBrowserProcess {
    fn page_metadata(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserProcessError> {
        if cancellation.is_cancelled() || self.live.is_none() {
            return Err(BrowserProcessError);
        }
        match &self.mode {
            FakeMode::Healthy | FakeMode::FailLaunch => {
                let url = self
                    .state
                    .page
                    .lock()
                    .map_err(|_error| BrowserProcessError)?
                    .url
                    .clone();
                PageMetadata::new(url, "").map_err(|_error| BrowserProcessError)
            }
            FakeMode::FailMetadata => Err(BrowserProcessError),
            FakeMode::Page(url, title) => {
                PageMetadata::new(url.clone(), title.clone()).map_err(|_error| BrowserProcessError)
            }
        }
    }

    fn accessibility_tree(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<RawAccessibilityTree, BrowserProcessError> {
        self.available(cancellation)?;
        if self.state.snapshot_failing.load(Ordering::Acquire) {
            return Err(BrowserProcessError);
        }
        let page = self
            .state
            .page
            .lock()
            .map_err(|_error| BrowserProcessError)?;
        RawAccessibilityTree::new(page.document_id.clone(), page.tree.clone())
    }

    fn document_id(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserProcessError> {
        self.available(cancellation)?;
        self.state
            .page
            .lock()
            .map(|page| page.document_id.clone())
            .map_err(|_error| BrowserProcessError)
    }

    fn navigate(
        &mut self,
        url: &NavigationUrl,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        self.act(cancellation, |page, behavior| {
            let policy = NavigationPolicy::new(url);
            fake_load(page, behavior, &policy, url.as_str())?;
            page.policy = Some(policy);
            behavior
                .actions
                .push(FakeAction::Navigate(url.as_str().to_owned()));
            Ok(ActionReport::default())
        })
    }

    fn click(
        &mut self,
        backend_node_id: i64,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let mut effect = None;
        let report = self.act(cancellation, |page, behavior| {
            effect = behavior.clicks.get(&backend_node_id).cloned();
            let report = match effect.clone() {
                Some(FakeClickEffect::Navigate(target)) => {
                    let policy = page
                        .policy
                        .clone()
                        .ok_or(BrowserActionError::NavigationDenied)?;
                    fake_load(page, behavior, &policy, &target)?;
                    ActionReport::default()
                }
                Some(FakeClickEffect::Popup) => ActionReport::new(1),
                _ => ActionReport::default(),
            };
            behavior.actions.push(FakeAction::Click(backend_node_id));
            Ok(report)
        })?;
        if let Some(effect) = effect {
            self.simulate_download(&effect);
        }
        Ok(report)
    }

    fn type_text(
        &mut self,
        backend_node_id: i64,
        text: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        self.act(cancellation, |_page, behavior| {
            behavior
                .actions
                .push(FakeAction::Type(backend_node_id, text.to_owned()));
            Ok(ActionReport::default())
        })
    }

    fn select_option(
        &mut self,
        backend_node_id: i64,
        label: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        self.act(cancellation, |_page, behavior| {
            if behavior.rejected_options.contains(label) {
                return Err(BrowserActionError::NotActionable);
            }
            behavior
                .actions
                .push(FakeAction::Select(backend_node_id, label.to_owned()));
            Ok(ActionReport::default())
        })
    }

    fn fill_secret(
        &mut self,
        backend_node_id: i64,
        field: AutofillField,
        secret: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        self.act(cancellation, |_page, behavior| {
            let accepted = behavior
                .field_kinds
                .get(&backend_node_id)
                .is_some_and(|kind| field.accepts(kind));
            if !accepted {
                return Err(BrowserActionError::NotActionable);
            }
            let digest = format!("{:x}", Sha256::digest(secret.as_bytes()));
            behavior
                .actions
                .push(FakeAction::Fill(backend_node_id, digest));
            Ok(ActionReport::default())
        })
    }

    fn configure_downloads(
        &mut self,
        gate: Option<&DownloadGate>,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError> {
        self.available(cancellation)?;
        self.gate = gate.cloned();
        self.state
            .download_configurations
            .lock()
            .map_err(|_error| BrowserProcessError)?
            .push(gate.cloned());
        Ok(())
    }

    fn take_download_events(&mut self, _cancellation: &CancellationToken) -> Vec<DownloadEvent> {
        std::mem::take(&mut self.download_events)
    }

    #[cfg(feature = "test-fixtures")]
    fn load_fixture_document(
        &mut self,
        _html: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError> {
        self.available(cancellation)?;
        let mut page = self
            .state
            .page
            .lock()
            .map_err(|_error| BrowserProcessError)?;
        page.document_id.push_str("-fixture");
        Ok(())
    }

    fn terminate(&mut self) -> Result<(), BrowserProcessError> {
        if let Some(live) = self.live.take() {
            live.fetch_sub(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn process_id(&self) -> Option<u32> {
        None
    }
}

impl Drop for FakeBrowserProcess {
    fn drop(&mut self) {
        let _ignored = self.terminate();
    }
}
