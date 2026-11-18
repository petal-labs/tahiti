use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use tahiti_driver::CancellationToken;

use crate::{BrowserError, PageMetadata, RawAccessibilityTree, model::valid_profile_id};

/// Fixed, non-inherited search path for Chromium wrapper scripts.
const BROWSER_PATH: &str = "/usr/bin:/bin";
/// Closed loopback discard port: every proxied request fails, so the browser
/// has no network until brokered egress is wired in.
const DENY_ALL_PROXY: &str = "--proxy-server=http://127.0.0.1:9";

/// Exact Chromium invocation chosen by the broker; never caller-supplied.
#[derive(Clone, Eq, PartialEq)]
pub struct LaunchSpec {
    profile_dir: PathBuf,
    arguments: Vec<String>,
    environment: Vec<(String, String)>,
}

impl LaunchSpec {
    /// Builds the hardened launch for one mounted profile directory.
    ///
    /// CDP is available only over the inherited `--remote-debugging-pipe`
    /// descriptors, so no TCP or Unix `DevTools` listener exists. The browser's
    /// own sandbox stays enabled and the environment is a fixed allowlist.
    /// All browser traffic, including loopback, QUIC, and `WebRTC` UDP, is
    /// forced through a deny-all proxy so the browser cannot open connections.
    ///
    /// # Errors
    ///
    /// Rejects relative, non-UTF-8, or non-profile directories.
    pub fn new(profile_dir: &Path) -> Result<Self, BrowserError> {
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
            DENY_ALL_PROXY,
            "--proxy-bypass-list=<-loopback>",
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
        })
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
    tree: Value,
}

struct FakeState {
    mode: Mutex<FakeMode>,
    page: Mutex<FakePage>,
    snapshot_failing: AtomicBool,
    specs: Mutex<Vec<LaunchSpec>>,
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
                    tree: json!([{
                        "nodeId": "1",
                        "role": {"type": "role", "value": "RootWebArea"},
                        "name": {"type": "computedString", "value": ""},
                        "childIds": [],
                        "backendDOMNodeId": 1,
                    }]),
                }),
                snapshot_failing: AtomicBool::new(false),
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

    pub fn recover(&self) {
        self.set_mode(FakeMode::Healthy);
        self.state.snapshot_failing.store(false, Ordering::Release);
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
        }))
    }
}

struct FakeBrowserProcess {
    mode: FakeMode,
    state: Arc<FakeState>,
    live: Option<Arc<AtomicUsize>>,
}

impl FakeBrowserProcess {
    fn available(&self, cancellation: &CancellationToken) -> Result<(), BrowserProcessError> {
        if cancellation.is_cancelled() || self.live.is_none() {
            return Err(BrowserProcessError);
        }
        Ok(())
    }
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
                PageMetadata::new("about:blank", "").map_err(|_error| BrowserProcessError)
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
