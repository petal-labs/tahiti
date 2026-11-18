use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{BufRead, BufReader, PipeWriter, Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    thread,
    time::{Duration, Instant},
};

use command_fds::{CommandFdExt, FdMapping};
use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};
use tahiti_driver::CancellationToken;

use crate::{
    ActionReport, AutofillField, BrowserActionError, BrowserError, BrowserLauncher, BrowserProcess,
    BrowserProcessError, DownloadBlock, DownloadEvent, DownloadGate, LaunchSpec, NavigationUrl,
    PageMetadata, RawAccessibilityTree, model::MAX_TITLE_BYTES, navigation::NavigationPolicy,
    snapshot::valid_document_id,
};

/// Chromium reads CDP commands from fd 3 and writes replies to fd 4.
const CDP_COMMAND_FD: i32 = 3;
const CDP_REPLY_FD: i32 = 4;
/// Bounds every CDP reply, including accessibility trees of hostile pages.
const MAX_CDP_MESSAGE_BYTES: u64 = 4 * 1024 * 1024;
/// CDP traversal depth; deeper than the snapshot limit because ignored
/// wrapper nodes are hoisted through before depth is counted.
const MAX_AX_FETCH_DEPTH: u64 = 128;
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TARGETS: usize = 64;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const GRACEFUL_EXIT: Duration = Duration::from_secs(5);
/// How long an action waits for a page-initiated navigation to begin.
const SETTLE_WINDOW: Duration = Duration::from_millis(400);
/// Every request pauses so main-frame documents can be checked against the
/// navigation's origin and proxy challenges answered inside the broker.
/// Main-frame documents also pause at the response stage so an in-tunnel
/// egress refusal (the proxy's bodyless 403, ADR-021) is classified the same
/// way on every platform.
const FETCH_PATTERNS: &str = r#"[{"urlPattern":"*","requestStage":"Request"},{"urlPattern":"*","resourceType":"Document","requestStage":"Response"}]"#;
/// Broker-owned page functions; callers never supply script.
/// Sets a verified main-frame input's value through the native setter and
/// fires the events forms listen for; never relies on focus.
const FILL_SECRET: &str = "function (value, kinds) { \
    if (!(this instanceof HTMLInputElement) || !this.isConnected || window.top !== window \
        || !kinds.includes(this.type) || this.disabled || this.readOnly) { return 'refused'; } \
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; \
    setter.call(this, value); \
    this.dispatchEvent(new Event('input', { bubbles: true })); \
    this.dispatchEvent(new Event('change', { bubbles: true })); \
    return 'filled'; }";
const SELECT_CONTENTS: &str =
    "function () { if (typeof this.select === 'function') { this.select(); } }";
const SELECT_OPTION: &str = "function (label) { \
    if (!(this instanceof HTMLSelectElement)) { return false; } \
    const option = Array.from(this.options).find((o) => o.label === label || o.text === label); \
    if (!option || option.disabled) { return false; } \
    this.value = option.value; \
    this.dispatchEvent(new Event('input', { bubbles: true })); \
    this.dispatchEvent(new Event('change', { bubbles: true })); \
    return true; }";

/// Launches a real headless Chromium with CDP reachable only over pipes.
pub struct ChromiumLauncher {
    executable: PathBuf,
    timeout: Duration,
}

impl ChromiumLauncher {
    /// Configures a trusted, operator-supplied Chromium executable.
    ///
    /// # Errors
    ///
    /// Rejects relative, missing, or non-executable paths and unbounded timeouts.
    pub fn new(executable: PathBuf, timeout: Duration) -> Result<Self, BrowserError> {
        let executable_file = executable.is_absolute()
            && fs::metadata(&executable).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            });
        if !executable_file || timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            executable,
            timeout,
        })
    }
}

impl fmt::Debug for ChromiumLauncher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChromiumLauncher { redacted: true }")
    }
}

impl BrowserLauncher for ChromiumLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn BrowserProcess>, BrowserProcessError> {
        if cancellation.is_cancelled() {
            return Err(BrowserProcessError);
        }
        let (child_commands, commands) = std::io::pipe().map_err(|_error| BrowserProcessError)?;
        let (replies, child_replies) = std::io::pipe().map_err(|_error| BrowserProcessError)?;
        let mut command = Command::new(&self.executable);
        command
            .args(spec.arguments())
            .env_clear()
            .envs(spec.environment().iter().map(|(name, value)| (name, value)))
            .current_dir(spec.profile_dir())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .fd_mappings(vec![
                FdMapping {
                    parent_fd: child_commands.into(),
                    child_fd: CDP_COMMAND_FD,
                },
                FdMapping {
                    parent_fd: child_replies.into(),
                    child_fd: CDP_REPLY_FD,
                },
            ])
            .map_err(|_error| BrowserProcessError)?;
        let child = command.spawn().map_err(|_error| BrowserProcessError)?;
        // The command owns the child's pipe ends; close them so browser exit is observable.
        drop(command);
        let (sender, messages) = mpsc::sync_channel(64);
        let reader = thread::Builder::new()
            .name("tahiti-cdp-reader".to_owned())
            .spawn(move || read_messages(replies, &sender));
        let mut process = ChromiumProcess {
            child: Some(child),
            commands: Some(commands),
            messages,
            next_id: 1,
            timeout: self.timeout,
            page_session: None,
            page_target: None,
            main_frame: None,
            proxy_credentials: spec
                .proxy_credentials()
                .map(|(username, password)| (username.to_owned(), password.to_owned())),
            policy: None,
            flags: ActionFlags::default(),
            fixture_loading: false,
            popup_frames: BTreeSet::new(),
            popups_blocked: 0,
            pending_popups: BTreeMap::new(),
            download_gate: None,
            download_events: Vec::new(),
            downloads_seen: BTreeSet::new(),
            downloads_stopped: BTreeSet::new(),
        };
        if reader.is_err() {
            let _ignored = process.terminate();
            return Err(BrowserProcessError);
        }
        Ok(Box::new(process))
    }
}

/// Per-action observations about main-frame documents.
#[derive(Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct ActionFlags {
    /// A main-frame document left the navigation's origin and was refused.
    policy_denied: bool,
    /// A main-frame document request was let through.
    navigation_started: bool,
    /// A main-frame document was answered with the egress proxy's refusal.
    egress_refused: bool,
    /// A navigation turned into a download, so no new document will commit.
    download_started: bool,
}

struct ChromiumProcess {
    child: Option<Child>,
    commands: Option<PipeWriter>,
    messages: Receiver<Result<Vec<u8>, BrowserProcessError>>,
    next_id: u64,
    timeout: Duration,
    /// Flattened CDP session attached to the page target.
    page_session: Option<String>,
    page_target: Option<String>,
    main_frame: Option<String>,
    proxy_credentials: Option<(String, String)>,
    /// Same-origin scope of the latest typed navigation; `None` denies all.
    policy: Option<NavigationPolicy>,
    /// What happened to main-frame documents since the action began.
    flags: ActionFlags,
    /// Lets a trusted `data:` fixture document load (`test-fixtures` only).
    fixture_loading: bool,
    /// Main frames of closed popups; their document requests are refused.
    popup_frames: BTreeSet<String>,
    /// New page targets closed while paused since the action began.
    popups_blocked: usize,
    /// Popups awaiting confirmation that their deny-all interception is on,
    /// keyed by the `Fetch.enable` request id.
    pending_popups: BTreeMap<u64, (String, String)>,
    /// Download policy enforced while transfers run; `None` denies all.
    download_gate: Option<DownloadGate>,
    download_events: Vec<DownloadEvent>,
    downloads_seen: BTreeSet<String>,
    /// Downloads already blocked or cancelled; later progress is ignored.
    downloads_stopped: BTreeSet<String>,
}

impl ChromiumProcess {
    fn call(
        &mut self,
        method: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Value, BrowserProcessError> {
        self.call_with(method, &json!({}), None, deadline, cancellation)
    }

    fn call_with(
        &mut self,
        method: &str,
        params: &Value,
        session: Option<&str>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Value, BrowserProcessError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut request = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            request["sessionId"] = json!(session);
        }
        let mut message = serde_json::to_vec(&request).map_err(|_error| BrowserProcessError)?;
        message.push(0);
        let commands = self.commands.as_mut().ok_or(BrowserProcessError)?;
        commands
            .write_all(&message)
            .and_then(|()| commands.flush())
            .map_err(|_error| BrowserProcessError)?;
        loop {
            if cancellation.is_cancelled() {
                return Err(BrowserProcessError);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(BrowserProcessError)?;
            match self.messages.recv_timeout(remaining.min(POLL_INTERVAL)) {
                Ok(Ok(bytes)) => {
                    let reply: Value =
                        serde_json::from_slice(&bytes).map_err(|_error| BrowserProcessError)?;
                    if reply["id"].as_u64() != Some(id) {
                        self.handle_event(&reply);
                        continue;
                    }
                    if reply.get("error").is_some() {
                        return Err(BrowserProcessError);
                    }
                    return Ok(reply["result"].clone());
                }
                Ok(Err(error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(BrowserProcessError),
            }
        }
    }

    /// Attaches once to the page target; page domains are unavailable on the
    /// browser endpoint the pipe connects to.
    fn page_session(
        &mut self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserProcessError> {
        if let Some(session) = &self.page_session {
            return Ok(session.clone());
        }
        let result = self.call("Target.getTargets", deadline, cancellation)?;
        let target_id = result["targetInfos"]
            .as_array()
            .filter(|targets| targets.len() <= MAX_TARGETS)
            .and_then(|targets| targets.iter().find(|target| target["type"] == "page"))
            .and_then(|page| page["targetId"].as_str())
            .ok_or(BrowserProcessError)?
            .to_owned();
        // Recorded before attaching: the attach itself announces this target,
        // and it must never be mistaken for a popup.
        self.page_target = Some(target_id.clone());
        let attached = self.call_with(
            "Target.attachToTarget",
            &json!({"targetId": target_id, "flatten": true}),
            None,
            deadline,
            cancellation,
        )?;
        let session = attached["sessionId"]
            .as_str()
            .filter(|session| valid_document_id(session))
            .ok_or(BrowserProcessError)?
            .to_owned();
        let frame = self.call_with(
            "Page.getFrameTree",
            &json!({}),
            Some(&session),
            deadline,
            cancellation,
        )?;
        let frame_id = frame["frameTree"]["frame"]["id"]
            .as_str()
            .filter(|frame| valid_document_id(frame))
            .ok_or(BrowserProcessError)?
            .to_owned();
        let patterns: Value =
            serde_json::from_str(FETCH_PATTERNS).map_err(|_error| BrowserProcessError)?;
        self.call_with(
            "Fetch.enable",
            &json!({"patterns": patterns, "handleAuthRequests": true}),
            Some(&session),
            deadline,
            cancellation,
        )?;
        self.main_frame = Some(frame_id);
        // Every new target starts paused before its first request: popups are
        // closed unrun, and related iframes and workers are resumed. Browser
        // level covers unrelated windows; page level covers the opener's.
        let paused = json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true});
        self.call_with(
            "Target.setAutoAttach",
            &paused,
            None,
            deadline,
            cancellation,
        )?;
        // Browser-level interception sees every target's documents from the
        // moment the target exists, including a popup's first navigation,
        // which can start before the popup's own session is attached.
        self.call_with(
            "Fetch.enable",
            &json!({"patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}]}),
            None,
            deadline,
            cancellation,
        )?;
        self.call_with(
            "Target.setAutoAttach",
            &paused,
            Some(&session),
            deadline,
            cancellation,
        )?;
        self.page_session = Some(session.clone());
        Ok(session)
    }

    /// Sends a command whose reply is not awaited and returns its id.
    fn send_only(&mut self, method: &str, params: &Value, session: Option<&str>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut request = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            request["sessionId"] = json!(session);
        }
        if let (Ok(mut message), Some(commands)) =
            (serde_json::to_vec(&request), self.commands.as_mut())
        {
            message.push(0);
            let _ignored = commands.write_all(&message).and_then(|()| commands.flush());
        }
        id
    }

    /// Answers paused requests and authentication challenges.
    fn handle_event(&mut self, event: &Value) {
        let session = event["sessionId"].as_str().map(str::to_owned);
        let params = &event["params"];
        if event["method"] == "Target.attachedToTarget" {
            self.attached(params);
            return;
        }
        if session.is_none() {
            match event["method"].as_str() {
                Some("Browser.downloadWillBegin") => {
                    self.download_began(params);
                    return;
                }
                Some("Browser.downloadProgress") => {
                    self.download_progressed(params);
                    return;
                }
                _ => {}
            }
        }
        if let Some((child, target)) = event["id"]
            .as_u64()
            .and_then(|id| self.pending_popups.remove(&id))
        {
            // The popup's interception is now active, so resuming it lets its
            // opener continue while every request it makes is refused.
            self.send_only("Runtime.runIfWaitingForDebugger", &json!({}), Some(&child));
            self.send_only("Target.closeTarget", &json!({"targetId": target}), None);
            return;
        }
        let Some(request_id) = params["requestId"].as_str().map(str::to_owned) else {
            return;
        };
        match event["method"].as_str() {
            Some("Fetch.requestPaused") if session.is_none() => {
                let frame = params["frameId"].as_str().unwrap_or_default();
                let method = if self.popup_frames.contains(frame) {
                    "Fetch.failRequest"
                } else {
                    "Fetch.continueRequest"
                };
                self.send_only(
                    method,
                    &json!({"requestId": request_id, "errorReason": "BlockedByClient"}),
                    None,
                );
            }
            Some("Fetch.requestPaused") if session != self.page_session => {
                self.send_only(
                    "Fetch.failRequest",
                    &json!({"requestId": request_id, "errorReason": "BlockedByClient"}),
                    session.as_deref(),
                );
            }
            Some("Fetch.requestPaused") if params.get("responseStatusCode").is_some() => {
                let main_document = params["resourceType"] == "Document"
                    && params["frameId"].as_str() == self.main_frame.as_deref();
                if main_document && bodyless_forbidden(params) {
                    self.flags.egress_refused = true;
                }
                self.send_only(
                    "Fetch.continueRequest",
                    &json!({"requestId": request_id}),
                    session.as_deref(),
                );
            }
            Some("Fetch.requestPaused") => {
                self.page_request(params, session.as_deref(), &request_id);
            }
            Some("Fetch.authRequired") => {
                self.auth_required(params, session.as_deref(), &request_id);
            }
            _ => {}
        }
    }

    /// The broker's origin policy or the egress proxy refused a document.
    const fn refused(&self) -> bool {
        self.flags.policy_denied || self.flags.egress_refused
    }

    /// Applies the navigation's origin policy to a paused page request.
    fn page_request(&mut self, params: &Value, session: Option<&str>, request_id: &str) {
        let main_document = params["resourceType"] == "Document"
            && params["frameId"].as_str() == self.main_frame.as_deref();
        let url = params["request"]["url"].as_str().unwrap_or_default();
        let permitted = !main_document
            || self
                .policy
                .as_ref()
                .is_some_and(|policy| policy.permits(url))
            || (self.fixture_loading && url.starts_with("data:"));
        if permitted {
            self.flags.navigation_started |= main_document;
            self.send_only(
                "Fetch.continueRequest",
                &json!({"requestId": request_id}),
                session,
            );
        } else {
            self.flags.policy_denied = true;
            self.send_only(
                "Fetch.failRequest",
                &json!({"requestId": request_id, "errorReason": "BlockedByClient"}),
                session,
            );
        }
    }

    /// Answers the bridge's proxy challenge; refuses every other challenge.
    fn auth_required(&mut self, params: &Value, session: Option<&str>, request_id: &str) {
        let response = match (
            &self.proxy_credentials,
            params["authChallenge"]["source"].as_str(),
        ) {
            (Some((username, password)), Some("Proxy")) => json!({
                "response": "ProvideCredentials",
                "username": username,
                "password": password,
            }),
            _ => json!({"response": "CancelAuth"}),
        };
        self.send_only(
            "Fetch.continueWithAuth",
            &json!({"requestId": request_id, "authChallengeResponse": response}),
            session,
        );
    }

    /// Judges a new download's origin before any byte is accepted.
    fn download_began(&mut self, params: &Value) {
        let Some(guid) = params["guid"]
            .as_str()
            .filter(|guid| crate::downloads::valid_guid(guid))
            .map(str::to_owned)
        else {
            return;
        };
        if !self.downloads_seen.insert(guid.clone()) {
            return;
        }
        self.flags.download_started = true;
        let origin = DownloadGate::origin_of(params["url"].as_str().unwrap_or_default());
        self.download_events.push(DownloadEvent::Started {
            guid: guid.clone(),
            origin: origin.clone(),
        });
        let reason = match &self.download_gate {
            Some(gate) if !gate.admits(origin.as_deref()) => Some(DownloadBlock::UnapprovedOrigin),
            Some(_gate) if self.downloads_seen.len() > crate::downloads::MAX_SESSION_DOWNLOADS => {
                Some(DownloadBlock::LimitExceeded)
            }
            Some(_gate) => None,
            None => Some(DownloadBlock::UnapprovedOrigin),
        };
        if let Some(reason) = reason {
            self.stop_download(guid, reason);
        }
    }

    /// Stops an over-size transfer and reports completion or interruption.
    fn download_progressed(&mut self, params: &Value) {
        let Some(guid) = params["guid"].as_str().map(str::to_owned) else {
            return;
        };
        if !self.downloads_seen.contains(&guid) || self.downloads_stopped.contains(&guid) {
            return;
        }
        let max = self
            .download_gate
            .as_ref()
            .map_or(0, DownloadGate::max_bytes);
        let total = params["totalBytes"].as_f64().unwrap_or_default();
        let received = params["receivedBytes"].as_f64().unwrap_or_default();
        #[allow(clippy::cast_precision_loss)]
        let over = total > max as f64 || received > max as f64;
        match params["state"].as_str() {
            _ if over => self.stop_download(guid, DownloadBlock::TooLarge),
            Some("completed") => {
                self.downloads_stopped.insert(guid.clone());
                self.download_events.push(DownloadEvent::Completed { guid });
            }
            Some("canceled") => {
                self.downloads_stopped.insert(guid.clone());
                self.download_events.push(DownloadEvent::Blocked {
                    guid,
                    reason: DownloadBlock::Interrupted,
                });
            }
            _ => {}
        }
    }

    fn stop_download(&mut self, guid: String, reason: DownloadBlock) {
        self.send_only("Browser.cancelDownload", &json!({"guid": guid}), None);
        self.downloads_stopped.insert(guid.clone());
        self.download_events
            .push(DownloadEvent::Blocked { guid, reason });
    }

    /// Closes a newly attached page target before it runs; resumes others.
    fn attached(&mut self, params: &Value) {
        let target = params["targetInfo"]["targetId"]
            .as_str()
            .unwrap_or_default();
        let child = params["sessionId"].as_str().map(str::to_owned);
        let popup = params["targetInfo"]["type"] == "page"
            && !target.is_empty()
            && Some(target) != self.page_target.as_deref();
        if popup {
            // The opener blocks until its new window runs, so the popup is
            // resumed, but only once a deny-everything interception on its own
            // session is confirmed (see `handle_event`), and then closed.
            self.popups_blocked += 1;
            if self.popup_frames.len() >= MAX_TARGETS * 4 {
                self.popup_frames.clear();
            }
            // A page target's main frame shares its target ID.
            self.popup_frames.insert(target.to_owned());
            let patterns = json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]});
            match child {
                Some(child) if self.pending_popups.len() < MAX_TARGETS => {
                    let enabled = self.send_only("Fetch.enable", &patterns, Some(&child));
                    self.pending_popups
                        .insert(enabled, (child, target.to_owned()));
                }
                _ => {
                    self.send_only("Target.closeTarget", &json!({"targetId": target}), None);
                }
            }
        } else if params["waitingForDebugger"] == true {
            self.send_only(
                "Runtime.runIfWaitingForDebugger",
                &json!({}),
                child.as_deref(),
            );
        }
    }

    /// Waits until the frame shows `loader` with a complete document.
    fn wait_loaded(
        &mut self,
        session: &str,
        loader: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserActionError> {
        loop {
            if self.refused() {
                return Err(BrowserActionError::NavigationDenied);
            }
            let state = self
                .call_with(
                    "Runtime.evaluate",
                    &json!({"expression": "document.readyState", "returnByValue": true}),
                    Some(session),
                    deadline,
                    cancellation,
                )
                .map_err(|_error| BrowserActionError::NavigationFailed)?;
            let current = self
                .loader_id(session, deadline, cancellation)
                .map_err(|_error| BrowserActionError::NavigationFailed)?;
            if current == loader && state["result"]["value"] == "complete" {
                return Ok(());
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Lets a page-initiated navigation finish after an element action.
    fn settle(
        &mut self,
        session: &str,
        before: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let window = Instant::now() + SETTLE_WINDOW;
        loop {
            let current = self
                .loader_id(session, deadline, cancellation)
                .map_err(|_error| BrowserActionError::Unavailable)?;
            if self.refused() {
                return Err(BrowserActionError::NavigationDenied);
            }
            if current != before {
                self.wait_loaded(session, &current, deadline, cancellation)?;
                break;
            }
            // A navigation that became a download never commits a document.
            let settled = !self.flags.navigation_started || self.flags.download_started;
            if settled && Instant::now() >= window {
                break;
            }
            if Instant::now() >= deadline {
                return Err(BrowserActionError::NavigationFailed);
            }
            thread::sleep(POLL_INTERVAL);
        }
        self.sweep_popups(deadline, cancellation)
    }

    /// Closes every page target other than the session's own.
    fn sweep_popups(
        &mut self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let targets = self
            .call("Target.getTargets", deadline, cancellation)
            .map_err(|_error| BrowserActionError::Unavailable)?;
        let extra: Vec<String> =
            targets["targetInfos"]
                .as_array()
                .map_or_else(Vec::new, |targets| {
                    targets
                        .iter()
                        .filter(|target| target["type"] == "page")
                        .filter_map(|target| target["targetId"].as_str())
                        .filter(|target| Some(*target) != self.page_target.as_deref())
                        .take(MAX_TARGETS)
                        .map(str::to_owned)
                        .collect()
                });
        for target in &extra {
            self.send_only("Target.closeTarget", &json!({"targetId": target}), None);
        }
        let blocked = std::mem::take(&mut self.popups_blocked);
        Ok(ActionReport::new(extra.len() + blocked))
    }

    /// Prepares an element action: page session, baseline document, and
    /// fresh navigation flags.
    fn begin_action(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<(String, String, Instant), BrowserActionError> {
        let deadline = Instant::now() + self.timeout;
        let session = self
            .page_session(deadline, cancellation)
            .map_err(|_error| BrowserActionError::Unavailable)?;
        let before = self
            .loader_id(&session, deadline, cancellation)
            .map_err(|_error| BrowserActionError::Unavailable)?;
        self.flags = ActionFlags::default();
        self.popups_blocked = 0;
        Ok((session, before, deadline))
    }

    fn page_call(
        &mut self,
        method: &str,
        params: &Value,
        session: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
        error: BrowserActionError,
    ) -> Result<Value, BrowserActionError> {
        self.call_with(method, params, Some(session), deadline, cancellation)
            .map_err(|_error| error)
    }

    fn resolve_object(
        &mut self,
        backend_node_id: i64,
        session: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserActionError> {
        let resolved = self.page_call(
            "DOM.resolveNode",
            &json!({"backendNodeId": backend_node_id}),
            session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        resolved["object"]["objectId"]
            .as_str()
            .map(str::to_owned)
            .ok_or(BrowserActionError::ElementStale)
    }

    fn loader_id(
        &mut self,
        session: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserProcessError> {
        let tree = self.call_with(
            "Page.getFrameTree",
            &json!({}),
            Some(session),
            deadline,
            cancellation,
        )?;
        tree["frameTree"]["frame"]["loaderId"]
            .as_str()
            .filter(|loader| valid_document_id(loader))
            .map(str::to_owned)
            .ok_or(BrowserProcessError)
    }

    #[cfg(feature = "test-fixtures")]
    fn load_fixture(
        &mut self,
        html: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        let session = self.page_session(deadline, cancellation)?;
        let url = format!("data:text/html;charset=utf-8,{}", percent_encode(html));
        let navigated = self.call_with(
            "Page.navigate",
            &json!({"url": url}),
            Some(&session),
            deadline,
            cancellation,
        )?;
        if navigated.get("errorText").is_some() {
            return Err(BrowserProcessError);
        }
        let loader = navigated["loaderId"]
            .as_str()
            .ok_or(BrowserProcessError)?
            .to_owned();
        loop {
            let state = self.call_with(
                "Runtime.evaluate",
                &json!({"expression": "document.readyState", "returnByValue": true}),
                Some(&session),
                deadline,
                cancellation,
            )?;
            if state["result"]["value"] == "complete"
                && self.loader_id(&session, deadline, cancellation)? == loader
            {
                return Ok(());
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn kill_group(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        if let Some(group) = i32::try_from(child.id())
            .ok()
            .filter(|pid| *pid > 1)
            .and_then(Pid::from_raw)
        {
            let _ignored = kill_process_group(group, Signal::KILL);
        }
        let _ignored = child.kill();
        let _ignored = child.wait();
    }
}

impl BrowserProcess for ChromiumProcess {
    fn page_metadata(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            let result = self.call("Target.getTargets", deadline, cancellation)?;
            let targets = result["targetInfos"]
                .as_array()
                .filter(|targets| targets.len() <= MAX_TARGETS)
                .ok_or(BrowserProcessError)?;
            if let Some(page) = targets.iter().find(|target| target["type"] == "page") {
                let url = page["url"].as_str().ok_or(BrowserProcessError)?;
                let title = bounded_title(page["title"].as_str().unwrap_or_default());
                return PageMetadata::new(url, title).map_err(|_error| BrowserProcessError);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn accessibility_tree(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<RawAccessibilityTree, BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        let session = self.page_session(deadline, cancellation)?;
        let before = self.loader_id(&session, deadline, cancellation)?;
        let result = self.call_with(
            "Accessibility.getFullAXTree",
            &json!({"depth": MAX_AX_FETCH_DEPTH}),
            Some(&session),
            deadline,
            cancellation,
        )?;
        let after = self.loader_id(&session, deadline, cancellation)?;
        if before != after {
            return Err(BrowserProcessError);
        }
        let nodes = result.get("nodes").cloned().ok_or(BrowserProcessError)?;
        RawAccessibilityTree::new(after, nodes)
    }

    fn document_id(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<String, BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        let session = self.page_session(deadline, cancellation)?;
        self.loader_id(&session, deadline, cancellation)
    }

    fn navigate(
        &mut self,
        url: &NavigationUrl,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let (session, _before, deadline) = self.begin_action(cancellation)?;
        self.policy = Some(NavigationPolicy::new(url));
        let navigated = self.page_call(
            "Page.navigate",
            &json!({"url": url.as_str()}),
            &session,
            deadline,
            cancellation,
            BrowserActionError::NavigationFailed,
        )?;
        if let Some(error) = navigated.get("errorText").and_then(Value::as_str) {
            return Err(
                if self.refused() || error.contains("ERR_BLOCKED_BY_CLIENT") {
                    BrowserActionError::NavigationDenied
                } else {
                    BrowserActionError::NavigationFailed
                },
            );
        }
        if let Some(loader) = navigated["loaderId"].as_str().map(str::to_owned) {
            self.wait_loaded(&session, &loader, deadline, cancellation)?;
        }
        if self.refused() {
            return Err(BrowserActionError::NavigationDenied);
        }
        self.sweep_popups(deadline, cancellation)
    }

    fn click(
        &mut self,
        backend_node_id: i64,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let (session, before, deadline) = self.begin_action(cancellation)?;
        let node = json!({"backendNodeId": backend_node_id});
        self.page_call(
            "DOM.scrollIntoViewIfNeeded",
            &node,
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        let quads = self.page_call(
            "DOM.getContentQuads",
            &node,
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        let points: Vec<f64> = quads["quads"][0].as_array().map_or_else(Vec::new, |quad| {
            quad.iter().filter_map(Value::as_f64).collect()
        });
        if points.len() != 8 {
            return Err(BrowserActionError::NotActionable);
        }
        let x = (points[0] + points[2] + points[4] + points[6]) / 4.0;
        let y = (points[1] + points[3] + points[5] + points[7]) / 4.0;
        for (kind, button) in [
            ("mouseMoved", "none"),
            ("mousePressed", "left"),
            ("mouseReleased", "left"),
        ] {
            self.page_call(
                "Input.dispatchMouseEvent",
                &json!({"type": kind, "x": x, "y": y, "button": button, "clickCount": 1}),
                &session,
                deadline,
                cancellation,
                BrowserActionError::Unavailable,
            )?;
        }
        self.settle(&session, &before, deadline, cancellation)
    }

    fn type_text(
        &mut self,
        backend_node_id: i64,
        text: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let (session, before, deadline) = self.begin_action(cancellation)?;
        self.page_call(
            "DOM.focus",
            &json!({"backendNodeId": backend_node_id}),
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        let object = self.resolve_object(backend_node_id, &session, deadline, cancellation)?;
        self.page_call(
            "Runtime.callFunctionOn",
            &json!({"objectId": object, "functionDeclaration": SELECT_CONTENTS}),
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        let (method, params) = if text.is_empty() {
            (
                "Input.dispatchKeyEvent",
                json!({"type": "keyDown", "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8}),
            )
        } else {
            ("Input.insertText", json!({"text": text}))
        };
        self.page_call(
            method,
            &params,
            &session,
            deadline,
            cancellation,
            BrowserActionError::Unavailable,
        )?;
        self.send_only(
            "Runtime.releaseObject",
            &json!({"objectId": object}),
            Some(&session),
        );
        self.settle(&session, &before, deadline, cancellation)
    }

    fn select_option(
        &mut self,
        backend_node_id: i64,
        label: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let (session, before, deadline) = self.begin_action(cancellation)?;
        let object = self.resolve_object(backend_node_id, &session, deadline, cancellation)?;
        let selected = self.page_call(
            "Runtime.callFunctionOn",
            &json!({
                "objectId": object,
                "functionDeclaration": SELECT_OPTION,
                "arguments": [{"value": label}],
                "returnByValue": true,
            }),
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        self.send_only(
            "Runtime.releaseObject",
            &json!({"objectId": object}),
            Some(&session),
        );
        if selected["result"]["value"] != true {
            return Err(BrowserActionError::NotActionable);
        }
        self.settle(&session, &before, deadline, cancellation)
    }

    fn fill_secret(
        &mut self,
        backend_node_id: i64,
        field: AutofillField,
        secret: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionReport, BrowserActionError> {
        let (session, _before, deadline) = self.begin_action(cancellation)?;
        let frame = self
            .main_frame
            .clone()
            .ok_or(BrowserActionError::Unavailable)?;
        // A fresh isolated world on the main frame: page script cannot patch
        // its prototypes or the native value setter.
        let world = self.page_call(
            "Page.createIsolatedWorld",
            &json!({"frameId": frame, "worldName": "tahiti-autofill"}),
            &session,
            deadline,
            cancellation,
            BrowserActionError::Unavailable,
        )?;
        let context = world["executionContextId"]
            .as_i64()
            .ok_or(BrowserActionError::Unavailable)?;
        let resolved = self.page_call(
            "DOM.resolveNode",
            &json!({"backendNodeId": backend_node_id, "executionContextId": context}),
            &session,
            deadline,
            cancellation,
            BrowserActionError::ElementStale,
        )?;
        let object = resolved["object"]["objectId"]
            .as_str()
            .map(str::to_owned)
            .ok_or(BrowserActionError::ElementStale)?;
        // One call on the verified element: no focus, so nothing the page
        // does can redirect the value to another element or frame. The secret
        // is an argument and crosses only the broker's private CDP pipe.
        let filled = self.page_call(
            "Runtime.callFunctionOn",
            &json!({
                "objectId": object,
                "functionDeclaration": FILL_SECRET,
                "arguments": [{"value": secret}, {"value": field.input_types()}],
                "returnByValue": true,
            }),
            &session,
            deadline,
            cancellation,
            BrowserActionError::Unavailable,
        );
        self.send_only(
            "Runtime.releaseObject",
            &json!({"objectId": object}),
            Some(&session),
        );
        match filled?["result"]["value"].as_str() {
            Some("filled") => Ok(ActionReport::default()),
            Some("refused") => Err(BrowserActionError::NotActionable),
            _ => Err(BrowserActionError::Unavailable),
        }
    }

    fn configure_downloads(
        &mut self,
        gate: Option<&DownloadGate>,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        // Without a gate, downloads are denied outright: Chromium's default
        // folder is under HOME, which is the browser profile.
        let behavior = match gate {
            Some(gate) => json!({
                "behavior": "allowAndName",
                "downloadPath": gate.directory().to_str().ok_or(BrowserProcessError)?,
                "eventsEnabled": true,
            }),
            None => json!({"behavior": "deny"}),
        };
        self.call_with(
            "Browser.setDownloadBehavior",
            &behavior,
            None,
            deadline,
            cancellation,
        )?;
        self.download_gate = gate.cloned();
        Ok(())
    }

    fn take_download_events(&mut self, cancellation: &CancellationToken) -> Vec<DownloadEvent> {
        // A cheap round trip pumps any download events still in the pipe.
        let deadline = Instant::now() + self.timeout;
        let _pumped = self.call("Target.getTargets", deadline, cancellation);
        std::mem::take(&mut self.download_events)
    }

    #[cfg(feature = "test-fixtures")]
    fn load_fixture_document(
        &mut self,
        html: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserProcessError> {
        self.fixture_loading = true;
        let loaded = self.load_fixture(html, cancellation);
        self.fixture_loading = false;
        loaded
    }

    fn terminate(&mut self) -> Result<(), BrowserProcessError> {
        if self.child.is_none() {
            return Ok(());
        }
        let deadline = Instant::now() + GRACEFUL_EXIT;
        if let Some(mut commands) = self.commands.take() {
            let _ignored = commands
                .write_all(br#"{"id":0,"method":"Browser.close","params":{}}"#)
                .and_then(|()| commands.write_all(&[0]))
                .and_then(|()| commands.flush());
        }
        while Instant::now() < deadline {
            match self.child.as_mut().map(Child::try_wait) {
                Some(Ok(Some(_status))) => break,
                Some(Ok(None)) => thread::sleep(POLL_INTERVAL),
                _ => break,
            }
        }
        // Reap helpers even after a graceful exit; they share the browser's group.
        self.kill_group();
        self.child = None;
        Ok(())
    }

    fn process_id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }
}

impl Drop for ChromiumProcess {
    fn drop(&mut self) {
        self.commands = None;
        self.kill_group();
    }
}

/// Splits NUL-delimited CDP messages. An oversized message is discarded and
/// reported as an error, and reading continues with the next message.
fn read_messages(replies: impl Read, sender: &SyncSender<Result<Vec<u8>, BrowserProcessError>>) {
    let mut reader = BufReader::new(replies);
    loop {
        let mut message = Vec::new();
        let read = (&mut reader)
            .take(MAX_CDP_MESSAGE_BYTES + 1)
            .read_until(0, &mut message);
        match read {
            Ok(0) | Err(_) => return,
            Ok(_) if message.last() != Some(&0) => {
                drop(message);
                if sender.send(Err(BrowserProcessError)).is_err()
                    || !matches!(reader.skip_until(0), Ok(skipped) if skipped > 0)
                {
                    return;
                }
            }
            Ok(_) => {
                message.pop();
                if sender.send(Ok(message)).is_err() {
                    return;
                }
            }
        }
    }
}

/// The egress proxy's in-tunnel refusal: 403 with an empty body.
fn bodyless_forbidden(params: &Value) -> bool {
    params["responseStatusCode"] == 403
        && params["responseHeaders"].as_array().is_some_and(|headers| {
            headers.iter().any(|header| {
                header["name"]
                    .as_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case("content-length"))
                    && header["value"] == "0"
            })
        })
}

#[cfg(feature = "test-fixtures")]
fn percent_encode(text: &str) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() {
            encoded.push(char::from(byte));
        } else {
            let _infallible = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn bounded_title(title: &str) -> &str {
    if title.len() <= MAX_TITLE_BYTES {
        return title;
    }
    let mut end = MAX_TITLE_BYTES;
    while !title.is_char_boundary(end) {
        end -= 1;
    }
    &title[..end]
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::{MAX_CDP_MESSAGE_BYTES, read_messages};

    #[test]
    fn oversized_cdp_message_is_skipped_without_stopping_the_reader() {
        let oversized = usize::try_from(MAX_CDP_MESSAGE_BYTES).expect("fits") + 10;
        let mut stream = vec![b'x'; oversized];
        stream.push(0);
        stream.extend_from_slice(b"{\"id\":2}\0");
        let (sender, receiver) = mpsc::sync_channel(4);
        read_messages(stream.as_slice(), &sender);
        drop(sender);
        let messages: Vec<_> = receiver.into_iter().collect();
        assert_eq!(messages.len(), 2);
        assert!(messages[0].is_err());
        assert_eq!(messages[1].as_deref().ok(), Some(&b"{\"id\":2}"[..]));
    }
}
