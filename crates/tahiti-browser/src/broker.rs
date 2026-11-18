use std::{
    collections::BTreeMap,
    fmt, mem,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_manager::{Clock, LeaseTarget, ManagerErrorCode};
use tahiti_protocol::Lease;

use tahiti_broker::{
    BrokerActionRequest, BrokerActionScope, BrokerCancellationToken, BrokerExecutionErrorCode,
    BrokerRetrySafety,
};

use crate::{
    AUTOFILL_ACTION, AUTOFILL_CONNECTOR, AccessibilitySnapshot, ActionReport, AutofillAuthority,
    AutofillAuthorityError, AutofillAuthorityRef, AutofillField, BrowserActionError,
    BrowserAuditDecision, BrowserAuditEvent, BrowserAuditSink, BrowserDownloads,
    BrowserEgressProvider, BrowserElementId, BrowserError, BrowserLauncher, BrowserLeaseVerifier,
    BrowserProcess, BrowserProfileKeyProvider, BrowserProfileRecord, BrowserProfileStore,
    BrowserRequest, BrowserResponse, BrowserSessionId, DownloadEvent, DownloadGate, DownloadState,
    DownloadSummary, LaunchSpec, NavigationUrl, PageMetadata, ProfileStoreErrorCode,
    api::{valid_option_label, valid_typed_text},
    autofill::{BrowserAutofillConnector, FillRejection, FillTarget},
    downloads::{block_reason, classify, discard, read_download, retryable, sha256},
    egress_bridge::{EgressBridge, Refusal},
    model::{ProfileScope, SessionOwner},
    snapshot::{self, ElementTarget, SnapshotBuildError},
    takeover::{BrowserControlId, TakeoverPolicy, UserAction},
};

const DEFAULT_MAX_SESSIONS: usize = 16;
const MAX_SESSIONS: usize = 256;
const DEFAULT_SNAPSHOT_TTL_MS: u64 = 30_000;
const MIN_SNAPSHOT_TTL_MS: u64 = 1_000;
const MAX_SNAPSHOT_TTL_MS: u64 = 300_000;
const DEFAULT_CONTROL_TTL_MS: u64 = 60_000;
const MIN_CONTROL_TTL_MS: u64 = 10_000;
const MAX_CONTROL_TTL_MS: u64 = 600_000;
#[cfg(feature = "test-fixtures")]
const MAX_FIXTURE_BYTES: usize = 64 * 1024;
/// Egress routes are refreshed this long before their identity expires.
const ROUTE_REFRESH_MARGIN_MS: u64 = 60_000;
const TYPEABLE_ROLES: [&str; 3] = ["textbox", "searchbox", "spinbutton"];
const SELECTABLE_ROLES: [&str; 2] = ["combobox", "listbox"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserLimits {
    max_sessions: usize,
    snapshot_ttl_ms: u64,
    control_ttl_ms: u64,
}

impl BrowserLimits {
    /// Bounds concurrent browser processes owned by one broker.
    ///
    /// # Errors
    ///
    /// Rejects zero or more than 256 sessions.
    pub fn new(max_sessions: usize) -> Result<Self, BrowserError> {
        if max_sessions == 0 || max_sessions > MAX_SESSIONS {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            max_sessions,
            snapshot_ttl_ms: DEFAULT_SNAPSHOT_TTL_MS,
            control_ttl_ms: DEFAULT_CONTROL_TTL_MS,
        })
    }

    /// Sets how long snapshot element IDs stay valid; lease expiry still caps it.
    ///
    /// # Errors
    ///
    /// Rejects lifetimes outside one second through five minutes.
    pub fn with_snapshot_ttl_ms(self, snapshot_ttl_ms: u64) -> Result<Self, BrowserError> {
        if !(MIN_SNAPSHOT_TTL_MS..=MAX_SNAPSHOT_TTL_MS).contains(&snapshot_ttl_ms) {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            snapshot_ttl_ms,
            ..self
        })
    }

    /// Sets how long a user's control lease lasts without renewal.
    ///
    /// # Errors
    ///
    /// Rejects lifetimes outside ten seconds through ten minutes.
    pub fn with_control_ttl_ms(self, control_ttl_ms: u64) -> Result<Self, BrowserError> {
        if !(MIN_CONTROL_TTL_MS..=MAX_CONTROL_TTL_MS).contains(&control_ttl_ms) {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            control_ttl_ms,
            ..self
        })
    }
}

impl Default for BrowserLimits {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            snapshot_ttl_ms: DEFAULT_SNAPSHOT_TTL_MS,
            control_ttl_ms: DEFAULT_CONTROL_TTL_MS,
        }
    }
}

/// Element IDs from the most recent snapshot and everything they are bound to.
/// Who a snapshot's element IDs belong to.
#[derive(Clone, Eq, PartialEq)]
enum SnapshotBinding {
    /// The agent, through its sandbox lease.
    Lease {
        lease_id: String,
        sandbox_id: String,
    },
    /// A controlling user, through its control lease.
    Control(BrowserControlId),
}

impl SnapshotBinding {
    fn lease(target: &LeaseTarget) -> Self {
        Self::Lease {
            lease_id: target.lease_id().to_owned(),
            sandbox_id: target.sandbox_id().to_owned(),
        }
    }

    fn key(&self) -> &str {
        match self {
            Self::Lease { lease_id, .. } => lease_id,
            Self::Control(control) => control.as_str(),
        }
    }
}

struct SnapshotState {
    binding: SnapshotBinding,
    /// Control epoch the IDs were issued in; any transfer invalidates them.
    epoch: u64,
    document_id: String,
    expires_at_unix_ms: u64,
    elements: BTreeMap<BrowserElementId, ElementTarget>,
}

/// A user's exclusive, expiring control lease.
#[derive(Clone)]
pub(crate) struct UserControl {
    owner: SessionOwner,
    principal: String,
    control_id: BrowserControlId,
    expires_at_unix_ms: u64,
}

/// Who may act on the session. The agent controls it unless a user holds
/// an unexpired control lease.
#[derive(Clone, Default)]
pub(crate) enum Controller {
    #[default]
    Agent,
    User(UserControl),
}

pub(crate) struct LiveSession {
    pub(crate) process: Box<dyn BrowserProcess>,
    bridge: EgressBridge,
    generation: u64,
    snapshot: Option<SnapshotState>,
    pub(crate) controller: Controller,
    /// Increments on every control transfer.
    pub(crate) epoch: u64,
    /// The session's download policy and private directory, if enabled.
    download_gate: Option<DownloadGate>,
    downloads: Vec<DownloadRecord>,
}

/// Who is acting, and with which authority.
#[derive(Clone, Copy)]
enum Actor<'a> {
    Agent(&'a LeaseTarget),
    User(&'a BrowserControlId),
}

/// Which element, if any, an action targets and which roles may receive it.
struct ElementAction<'a> {
    element_id: &'a BrowserElementId,
    roles: Option<&'a [&'a str]>,
}

/// Whether a failed action could already have changed the page.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ActionKind {
    Navigation,
    Interaction,
}

pub(crate) type SharedSession = Arc<Mutex<LiveSession>>;

struct Session {
    owner: SessionOwner,
    profile_id: String,
    /// `None` while the session is reserved and its browser is starting.
    live: Option<SharedSession>,
}

/// The page after an action, and every download the action changed.
#[derive(Clone, Debug)]
pub struct ActionResult {
    page: PageMetadata,
    downloads: Vec<DownloadSummary>,
}

impl ActionResult {
    #[must_use]
    pub const fn page(&self) -> &PageMetadata {
        &self.page
    }

    #[must_use]
    pub fn downloads(&self) -> &[DownloadSummary] {
        &self.downloads
    }

    fn into_response(self) -> BrowserResponse {
        BrowserResponse::ActionCompleted {
            page: self.page,
            downloads: self.downloads,
        }
    }
}

/// One download the session has seen.
struct DownloadRecord {
    download_id: String,
    guid: String,
    origin: String,
    state: DownloadState,
}

impl DownloadRecord {
    fn summary(&self) -> DownloadSummary {
        DownloadSummary::new(
            self.download_id.clone(),
            self.origin.clone(),
            self.state.clone(),
        )
    }
}

/// An element that is still valid for the caller's session, lease, and page.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedElement {
    backend_node_id: i64,
    role: String,
}

impl ResolvedElement {
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Broker-internal DOM target for later typed actions; never guest-visible.
    #[allow(dead_code)]
    pub(crate) const fn backend_node_id(&self) -> i64 {
        self.backend_node_id
    }
}

impl fmt::Debug for ResolvedElement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResolvedElement { redacted: true }")
    }
}

type Sessions = Mutex<BTreeMap<BrowserSessionId, Session>>;

/// Authenticated typed broker that owns every browser process and profile.
pub struct BrowserBroker<L, S, P, K>
where
    L: BrowserLauncher,
    S: BrowserProfileStore,
    P: BrowserProfileKeyProvider,
    K: Clock,
{
    launcher: L,
    store: S,
    keys: P,
    clock: K,
    audit: Arc<dyn BrowserAuditSink>,
    leases: Arc<dyn BrowserLeaseVerifier>,
    egress: Option<Arc<dyn BrowserEgressProvider>>,
    autofill: Option<Arc<dyn AutofillAuthority>>,
    takeover: Option<TakeoverPolicy>,
    downloads: Option<BrowserDownloads>,
    limits: BrowserLimits,
    sessions: Sessions,
    sequence: AtomicU64,
}

impl<L, S, P, K> BrowserBroker<L, S, P, K>
where
    L: BrowserLauncher,
    S: BrowserProfileStore,
    P: BrowserProfileKeyProvider,
    K: Clock,
{
    #[must_use]
    pub fn new(
        launcher: L,
        store: S,
        keys: P,
        clock: K,
        audit: Arc<dyn BrowserAuditSink>,
        leases: Arc<dyn BrowserLeaseVerifier>,
        limits: BrowserLimits,
    ) -> Self {
        Self {
            launcher,
            store,
            keys,
            clock,
            audit,
            leases,
            egress: None,
            autofill: None,
            takeover: None,
            downloads: None,
            limits,
            sessions: Mutex::new(BTreeMap::new()),
            sequence: AtomicU64::new(0),
        }
    }

    /// Lets sessions download into a broker-owned quarantine area; completed
    /// files are published only through the artifact boundary. Without it,
    /// the browser denies every download.
    #[must_use]
    pub fn with_downloads(mut self, downloads: BrowserDownloads) -> Self {
        self.downloads = Some(downloads);
        self
    }

    /// Lets the listed users take exclusive control of their workspace's
    /// browser sessions. Without a policy every takeover is denied.
    #[must_use]
    pub fn with_takeover(mut self, policy: TakeoverPolicy) -> Self {
        self.takeover = Some(policy);
        self
    }

    /// Lets sessions fill broker-held credentials through the credential
    /// broker's authorization, approval, and revocation pipeline.
    /// Without an authority every autofill fails with `autofill_unavailable`.
    #[must_use]
    pub fn with_autofill(mut self, authority: Arc<dyn AutofillAuthority>) -> Self {
        self.autofill = Some(authority);
        self
    }

    /// Lets sessions reach the network through lease-bound egress routes.
    /// Without a provider every navigation fails with `egress_unavailable`.
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<dyn BrowserEgressProvider>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// Executes one typed request for the authenticated caller.
    ///
    /// # Errors
    ///
    /// Fails closed on identity, clock, key, profile, audit, or browser uncertainty.
    pub fn handle(
        &self,
        authorization: &AuthorizationContext,
        request: &BrowserRequest,
        cancellation: &CancellationToken,
    ) -> Result<BrowserResponse, BrowserError> {
        match request {
            BrowserRequest::StartBlankPage {} => {
                let (session_id, page) = self.start_blank_page(authorization, cancellation)?;
                Ok(BrowserResponse::SessionStarted { session_id, page })
            }
            BrowserRequest::PageMetadata { session_id } => Ok(BrowserResponse::PageMetadata {
                page: self.page_metadata(authorization, session_id, cancellation)?,
            }),
            BrowserRequest::StopSession { session_id } => {
                self.stop_session(authorization, session_id, cancellation)?;
                Ok(BrowserResponse::SessionStopped {
                    session_id: session_id.clone(),
                })
            }
            BrowserRequest::AccessibilitySnapshot {
                session_id,
                lease_id,
                sandbox_id,
            } => {
                let lease = LeaseTarget::new(lease_id, sandbox_id)
                    .map_err(|_error| BrowserError::invalid_request())?;
                Ok(BrowserResponse::AccessibilitySnapshot {
                    snapshot: self.accessibility_snapshot(
                        authorization,
                        session_id,
                        &lease,
                        cancellation,
                    )?,
                })
            }
            BrowserRequest::ListDownloads {
                session_id,
                lease_id,
                sandbox_id,
            } => Ok(BrowserResponse::Downloads {
                downloads: self.list_downloads(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    cancellation,
                )?,
            }),
            BrowserRequest::TakeControl { session_id } => {
                let (control_id, expires_at_unix_ms, snapshot) =
                    self.take_control(authorization, session_id, cancellation)?;
                Ok(BrowserResponse::ControlTaken {
                    control_id,
                    expires_at_unix_ms,
                    snapshot,
                })
            }
            BrowserRequest::RenewControl {
                session_id,
                control_id,
            } => Ok(BrowserResponse::ControlRenewed {
                expires_at_unix_ms: self.renew_control(
                    authorization,
                    session_id,
                    control_id,
                    cancellation,
                )?,
            }),
            BrowserRequest::ReleaseControl {
                session_id,
                control_id,
            } => {
                self.release_control(authorization, session_id, control_id, cancellation)?;
                Ok(BrowserResponse::ControlReleased {})
            }
            BrowserRequest::UserAction {
                session_id,
                control_id,
                action,
            } => self.user_action(authorization, session_id, control_id, action, cancellation),
            action => self.handle_action(authorization, action, cancellation),
        }
    }

    /// Executes a page action request: navigation, element actions, autofill.
    fn handle_action(
        &self,
        authorization: &AuthorizationContext,
        request: &BrowserRequest,
        cancellation: &CancellationToken,
    ) -> Result<BrowserResponse, BrowserError> {
        match request {
            BrowserRequest::Navigate {
                session_id,
                lease_id,
                sandbox_id,
                url,
            } => {
                let url = NavigationUrl::parse(url)?;
                let page = self.navigate(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    &url,
                    cancellation,
                )?;
                Ok(page.into_response())
            }
            BrowserRequest::Click {
                session_id,
                lease_id,
                sandbox_id,
                element_id,
            } => {
                let page = self.click(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    element_id,
                    cancellation,
                )?;
                Ok(page.into_response())
            }
            BrowserRequest::TypeText {
                session_id,
                lease_id,
                sandbox_id,
                element_id,
                text,
            } => {
                let page = self.type_text(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    element_id,
                    text,
                    cancellation,
                )?;
                Ok(page.into_response())
            }
            BrowserRequest::Autofill {
                session_id,
                lease_id,
                sandbox_id,
                element_id,
                field,
                request_id,
                credential_id,
                grant_id,
            } => {
                let page = self.autofill(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    element_id,
                    *field,
                    &AutofillAuthorityRef::new(request_id, credential_id, grant_id)?,
                    cancellation,
                )?;
                Ok(BrowserResponse::ActionCompleted {
                    page,
                    downloads: Vec::new(),
                })
            }
            BrowserRequest::SelectOption {
                session_id,
                lease_id,
                sandbox_id,
                element_id,
                option,
            } => {
                let page = self.select_option(
                    authorization,
                    session_id,
                    &lease_target(lease_id, sandbox_id)?,
                    element_id,
                    option,
                    cancellation,
                )?;
                Ok(page.into_response())
            }
            BrowserRequest::StartBlankPage {}
            | BrowserRequest::PageMetadata { .. }
            | BrowserRequest::StopSession { .. }
            | BrowserRequest::AccessibilitySnapshot { .. }
            | BrowserRequest::ListDownloads { .. }
            | BrowserRequest::TakeControl { .. }
            | BrowserRequest::RenewControl { .. }
            | BrowserRequest::ReleaseControl { .. }
            | BrowserRequest::UserAction { .. } => Err(BrowserError::invalid_request()),
        }
    }

    /// Starts an isolated browser on the workspace's own profile at `about:blank`.
    ///
    /// # Errors
    ///
    /// No process is launched unless identity, key, audit, and profile checks pass;
    /// any later failure terminates the process and releases the profile.
    pub fn start_blank_page(
        &self,
        authorization: &AuthorizationContext,
        cancellation: &CancellationToken,
    ) -> Result<(BrowserSessionId, PageMetadata), BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let scope = owner.profile_scope();
        let profile_id = scope.profile_id();
        let Ok(key) = self.keys.resolve(scope.tenant(), scope.workspace()) else {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(BrowserError::key_unavailable());
        };
        let session_id =
            BrowserSessionId::derive(&owner, now, self.sequence.fetch_add(1, Ordering::Relaxed));
        let reservation = match self.reserve(&owner, &profile_id, &session_id) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
                return Err(error);
            }
        };
        self.record(
            BrowserAuditDecision::StartAuthorized,
            &owner,
            &profile_id,
            now,
        )?;

        let desired = BrowserProfileRecord::desired(&scope, key);
        let record = self
            .store
            .ensure(&desired)
            .map_err(|_error| BrowserError::profile_unavailable())?;
        if !record_matches(&record, &desired, &scope) {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(BrowserError::integrity());
        }
        require_not_cancelled(cancellation)?;
        let mount = self
            .store
            .acquire(&profile_id, session_id.as_str())
            .map_err(|error| match error.code() {
                ProfileStoreErrorCode::Conflict => BrowserError::conflict(),
                ProfileStoreErrorCode::NotFound | ProfileStoreErrorCode::Unavailable => {
                    BrowserError::profile_unavailable()
                }
            })?;
        let hold = ProfileHold {
            store: &self.store,
            profile_id: &profile_id,
            session_id: &session_id,
            armed: true,
        };
        crate::profile::enforce_preferences(mount.path())
            .map_err(|_error| BrowserError::profile_unavailable())?;
        let bridge = EgressBridge::start().ok_or_else(BrowserError::launch_failed)?;
        let (proxy_username, proxy_password) = bridge.credentials();
        let spec = LaunchSpec::new(mount.path(), bridge.address(), bridge.authority_pin())
            .map_err(|_error| BrowserError::profile_unavailable())?
            .with_proxy_credentials(proxy_username, proxy_password);
        let mut process = self
            .launcher
            .launch(&spec, cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::launch_failed()))?;
        let page = match process.page_metadata(cancellation) {
            Ok(page) if page.is_blank() => page,
            Ok(_unexpected) => {
                let _ignored = process.terminate();
                return Err(BrowserError::integrity());
            }
            Err(_error) => {
                let _ignored = process.terminate();
                return Err(cancelled_or(
                    cancellation,
                    BrowserError::browser_unavailable(),
                ));
            }
        };
        let gate = match &self.downloads {
            Some(downloads) => {
                match downloads.open_session(session_id.as_str(), owner.tenant(), owner.workspace())
                {
                    Ok(gate) => Some(gate),
                    Err(error) => {
                        let _ignored = process.terminate();
                        return Err(error);
                    }
                }
            }
            None => None,
        };
        if process
            .configure_downloads(gate.as_ref(), cancellation)
            .is_err()
        {
            let _ignored = process.terminate();
            remove_download_directory(gate.as_ref());
            return Err(BrowserError::launch_failed());
        }
        reservation.commit(process, bridge, gate)?;
        hold.disarm();
        Ok((session_id, page))
    }

    /// Returns bounded metadata for a session owned by the caller.
    ///
    /// # Errors
    ///
    /// Sessions of other tenants, workspaces, or runs are reported as not found.
    pub fn page_metadata(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, live) = self.owned_session(&owner, session_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, &owner, &profile_id, now)?;
        self.record(
            BrowserAuditDecision::MetadataAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        live.process
            .page_metadata(cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))
    }

    /// Terminates a caller-owned session and releases its retained profile.
    ///
    /// # Errors
    ///
    /// Unknown or foreign sessions are not found; store uncertainty is reported
    /// after the browser has already been stopped.
    pub fn stop_session(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, live) = self.owned_session(&owner, session_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, &owner, &profile_id, now)?;
        self.record(
            BrowserAuditDecision::StopAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        self.sessions
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?
            .remove(session_id);
        live.snapshot = None;
        let terminated = live
            .process
            .terminate()
            .map_err(|_error| BrowserError::browser_unavailable());
        remove_download_directory(live.download_gate.as_ref());
        drop(live);
        self.store
            .release(&profile_id, session_id.as_str())
            .map_err(|_error| BrowserError::profile_unavailable())?;
        terminated
    }

    /// Returns a redacted, bounded accessibility tree of the session's page.
    ///
    /// Element IDs in the result replace any earlier snapshot's IDs. They are
    /// bound to this session, the caller's active sandbox lease, and the page
    /// document, and expire at the earlier of the snapshot TTL and lease expiry.
    ///
    /// # Errors
    ///
    /// Fails closed on identity, lease, audit, browser, or size uncertainty.
    pub fn accessibility_snapshot(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        cancellation: &CancellationToken,
    ) -> Result<AccessibilitySnapshot, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, live) = self.owned_session(&owner, session_id, now)?;
        let lease = self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, &owner, &profile_id, now)?;
        self.record(
            BrowserAuditDecision::SnapshotAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let epoch = live.epoch;
        let (snapshot, state, generation) = self.prepare_snapshot(
            &mut live,
            session_id,
            SnapshotBinding::lease(lease_target),
            epoch,
            now,
            lease.expires_at_unix_ms,
            cancellation,
        )?;
        live.generation = generation;
        live.snapshot = Some(state);
        Ok(snapshot)
    }

    /// Reads and redacts the page's tree into a snapshot bound to `binding`
    /// and `epoch`, without committing it.
    #[allow(clippy::too_many_arguments)]
    fn prepare_snapshot(
        &self,
        live: &mut LiveSession,
        session_id: &BrowserSessionId,
        binding: SnapshotBinding,
        epoch: u64,
        now: u64,
        authority_expires_at: u64,
        cancellation: &CancellationToken,
    ) -> Result<(AccessibilitySnapshot, SnapshotState, u64), BrowserError> {
        let tree = live
            .process
            .accessibility_tree(cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))?;
        let generation = live.generation + 1;
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed).to_string();
        let generation_text = generation.to_string();
        let epoch_text = epoch.to_string();
        let built = snapshot::build(&tree, |ordinal| {
            BrowserElementId::derive(&[
                session_id.as_str(),
                binding.key(),
                tree.document_id(),
                &epoch_text,
                &generation_text,
                &sequence,
                &ordinal.to_string(),
            ])
        })
        .map_err(|error| match error {
            SnapshotBuildError::TooLarge => BrowserError::snapshot_too_large(),
            SnapshotBuildError::Malformed => BrowserError::browser_unavailable(),
        })?;
        let expires_at_unix_ms = now
            .saturating_add(self.limits.snapshot_ttl_ms)
            .min(authority_expires_at);
        let state = SnapshotState {
            binding,
            epoch,
            document_id: tree.document_id().to_owned(),
            expires_at_unix_ms,
            elements: built.elements.iter().cloned().collect(),
        };
        Ok((
            built.into_snapshot(generation, expires_at_unix_ms),
            state,
            generation,
        ))
    }

    /// Resolves an element ID from the session's latest snapshot.
    ///
    /// # Errors
    ///
    /// Unknown, superseded, expired, other-lease, and other-document element
    /// IDs all fail with the same `ElementExpired` error.
    pub fn resolve_element(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        cancellation: &CancellationToken,
    ) -> Result<ResolvedElement, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, live) = self.owned_session(&owner, session_id, now)?;
        self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, &owner, &profile_id, now)?;
        let target = self.resolve_locked(
            &mut live,
            &SnapshotBinding::lease(lease_target),
            element_id,
            &owner,
            &profile_id,
            now,
            cancellation,
        )?;
        self.record(
            BrowserAuditDecision::ElementAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        Ok(ResolvedElement {
            backend_node_id: target.backend_node_id,
            role: target.role,
        })
    }

    /// Navigates the session's page to `url` through the lease's egress route.
    ///
    /// Main-frame documents, including redirects, must stay in the URL's
    /// origin; the egress proxy separately allowlists every connection.
    ///
    /// # Errors
    ///
    /// `navigation_denied` for policy or egress refusals, `navigation_failed`
    /// for unreachable destinations, and the usual identity, lease, egress,
    /// audit, and browser failures.
    pub fn navigate(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        url: &NavigationUrl,
        cancellation: &CancellationToken,
    ) -> Result<ActionResult, BrowserError> {
        self.act(
            authorization,
            session_id,
            Actor::Agent(lease_target),
            None,
            (
                BrowserAuditDecision::NavigateAuthorized,
                ActionKind::Navigation,
            ),
            cancellation,
            |process, _target| process.navigate(url, cancellation),
        )
    }

    /// Clicks an element from the session's latest snapshot.
    ///
    /// # Errors
    ///
    /// Stale or foreign element IDs, denied navigations, popups, and an
    /// uncertain outcome (`Unsafe` retry) are reported with stable codes.
    pub fn click(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        cancellation: &CancellationToken,
    ) -> Result<ActionResult, BrowserError> {
        self.act(
            authorization,
            session_id,
            Actor::Agent(lease_target),
            Some(ElementAction {
                element_id,
                roles: None,
            }),
            (
                BrowserAuditDecision::ClickAuthorized,
                ActionKind::Interaction,
            ),
            cancellation,
            |process, target| process.click(target, cancellation),
        )
    }

    /// Replaces the value of an editable element with `text`.
    ///
    /// # Errors
    ///
    /// Non-editable elements are `element_not_actionable`; text is bounded
    /// and never recorded.
    pub fn type_text(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        text: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionResult, BrowserError> {
        if !valid_typed_text(text) {
            return Err(BrowserError::invalid_request());
        }
        self.act(
            authorization,
            session_id,
            Actor::Agent(lease_target),
            Some(ElementAction {
                element_id,
                roles: Some(&TYPEABLE_ROLES),
            }),
            (
                BrowserAuditDecision::TypeAuthorized,
                ActionKind::Interaction,
            ),
            cancellation,
            |process, target| process.type_text(target, text, cancellation),
        )
    }

    /// Selects the option labelled `option` in a select element.
    ///
    /// # Errors
    ///
    /// Non-select elements and missing or disabled options are
    /// `element_not_actionable`.
    pub fn select_option(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        option: &str,
        cancellation: &CancellationToken,
    ) -> Result<ActionResult, BrowserError> {
        if !valid_option_label(option) {
            return Err(BrowserError::invalid_request());
        }
        self.act(
            authorization,
            session_id,
            Actor::Agent(lease_target),
            Some(ElementAction {
                element_id,
                roles: Some(&SELECTABLE_ROLES),
            }),
            (
                BrowserAuditDecision::SelectAuthorized,
                ActionKind::Interaction,
            ),
            cancellation,
            |process, target| process.select_option(target, option, cancellation),
        )
    }

    /// Fills one broker-held credential field into an element of the page.
    ///
    /// The fill is authorized by the credential broker for the exact page
    /// origin and field, consumes one use of its approval grant, and is
    /// re-checked against the bound document immediately before typing. The
    /// value is never returned, audited, or logged.
    ///
    /// # Errors
    ///
    /// `autofill_denied` for any policy, grant, revocation, origin, or page
    /// change; `element_not_actionable` for another field kind;
    /// `credential_unavailable` for key-manager failure.
    #[allow(clippy::too_many_arguments)]
    pub fn autofill(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        field: AutofillField,
        references: &AutofillAuthorityRef,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.owned_session(&owner, session_id, now)?;
        self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
        let Some(authority) = self.autofill.as_ref() else {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(BrowserError::autofill_unavailable());
        };
        let (backend_node_id, document_id, origin, epoch) = self.autofill_target(
            &shared,
            lease_target,
            element_id,
            &owner,
            &profile_id,
            now,
            cancellation,
        )?;
        let request = BrokerActionScope::new(
            references.credential_id(),
            AUTOFILL_CONNECTOR,
            AUTOFILL_ACTION,
            field.resource(),
            &origin,
        )
        .and_then(|scope| {
            BrokerActionRequest::new(
                references.request_id(),
                lease_target.lease_id(),
                lease_target.sandbox_id(),
                scope,
            )
        })
        .map_err(|_error| BrowserError::invalid_request())?;
        let approved = match authority.approve(authorization, &request, references.grant_id()) {
            Ok(approved) => approved,
            Err(error) => {
                self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
                return Err(match error {
                    AutofillAuthorityError::Denied => BrowserError::autofill_denied(),
                    AutofillAuthorityError::Unavailable => BrowserError::autofill_unavailable(),
                });
            }
        };
        // The grant use is already burned: a failed record aborts the fill,
        // preferring denial over an unaudited secret use (ADR-026).
        self.record(
            BrowserAuditDecision::AutofillAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let broker_cancellation = BrokerCancellationToken::new();
        if cancellation.is_cancelled() {
            broker_cancellation.cancel();
        }
        let connector = Arc::new(BrowserAutofillConnector::armed(FillTarget {
            live: shared.clone(),
            backend_node_id,
            document_id,
            origin,
            field,
            epoch,
        }));
        if let Err(error) = authority.execute(approved, connector.clone(), &broker_cancellation) {
            let mapped = autofill_error(&error, connector.rejection());
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(mapped);
        }
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::action_uncertain())?;
        live.process
            .page_metadata(cancellation)
            .map_err(|_error| BrowserError::action_uncertain())
    }

    /// Resolves the fill target under the session lock: the element (which
    /// must be editable), the page's https origin, and its document.
    #[allow(clippy::too_many_arguments)]
    fn autofill_target(
        &self,
        shared: &SharedSession,
        lease_target: &LeaseTarget,
        element_id: &BrowserElementId,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<(i64, String, String, u64), BrowserError> {
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, owner, profile_id, now)?;
        let target = self.resolve_locked(
            &mut live,
            &SnapshotBinding::lease(lease_target),
            element_id,
            owner,
            profile_id,
            now,
            cancellation,
        )?;
        if !TYPEABLE_ROLES.contains(&target.role.as_str()) {
            self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
            return Err(BrowserError::element_not_actionable());
        }
        let origin = live
            .process
            .page_metadata(cancellation)
            .ok()
            .and_then(|page| NavigationUrl::parse(page.url()).ok())
            .map(|url| url.origin().to_owned());
        let Some(origin) = origin else {
            self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
            return Err(BrowserError::autofill_denied());
        };
        let document_id = live
            .process
            .document_id(cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))?;
        Ok((target.backend_node_id, document_id, origin, live.epoch))
    }

    /// A policy-listed user takes exclusive control of a session in their
    /// workspace. Waits for any in-flight agent action, invalidates every
    /// element ID issued before, and returns a fresh snapshot bound to the
    /// new control lease.
    ///
    /// # Errors
    ///
    /// `takeover_denied` for users the policy does not list, `not_found` for
    /// sessions outside their workspace, and `control_conflict` while another
    /// user holds control.
    pub fn take_control(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        cancellation: &CancellationToken,
    ) -> Result<(BrowserControlId, u64, AccessibilitySnapshot), BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.takeover_session(authorization, &owner, session_id, now)?;
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.expire_control(&mut live, &profile_id, now)?;
        if matches!(live.controller, Controller::User(_)) {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(BrowserError::control_conflict());
        }
        let expires_at_unix_ms = self.control_expiry(authorization, now);
        let epoch = live.epoch + 1;
        let control_id = BrowserControlId::derive(&[
            session_id.as_str(),
            authorization.principal(),
            &epoch.to_string(),
            &now.to_string(),
            &self.sequence.fetch_add(1, Ordering::Relaxed).to_string(),
        ]);
        let (snapshot, state, generation) = self.prepare_snapshot(
            &mut live,
            session_id,
            SnapshotBinding::Control(control_id.clone()),
            epoch,
            now,
            expires_at_unix_ms,
            cancellation,
        )?;
        // Recorded before the transfer: without audit the agent keeps control.
        self.record(BrowserAuditDecision::ControlTaken, &owner, &profile_id, now)?;
        live.controller = Controller::User(UserControl {
            owner,
            principal: authorization.principal().to_owned(),
            control_id: control_id.clone(),
            expires_at_unix_ms,
        });
        live.epoch = epoch;
        live.generation = generation;
        live.snapshot = Some(state);
        Ok((control_id, expires_at_unix_ms, snapshot))
    }

    /// Extends the caller's unexpired control lease.
    ///
    /// # Errors
    ///
    /// `control_invalid` once the lease is expired, released, or not theirs.
    pub fn renew_control(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        control_id: &BrowserControlId,
        cancellation: &CancellationToken,
    ) -> Result<u64, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.takeover_session(authorization, &owner, session_id, now)?;
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.user_gate(
            &mut live,
            authorization,
            control_id,
            &owner,
            &profile_id,
            now,
        )?;
        let expires_at_unix_ms = self.control_expiry(authorization, now);
        self.record(
            BrowserAuditDecision::ControlRenewed,
            &owner,
            &profile_id,
            now,
        )?;
        if let Controller::User(control) = &mut live.controller {
            control.expires_at_unix_ms = expires_at_unix_ms;
        }
        Ok(expires_at_unix_ms)
    }

    /// Hands control back to the agent. The agent must take a new snapshot:
    /// every element ID issued before is invalid.
    ///
    /// # Errors
    ///
    /// `control_invalid` once the lease is expired, released, or not theirs.
    pub fn release_control(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        control_id: &BrowserControlId,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.takeover_session(authorization, &owner, session_id, now)?;
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.user_gate(
            &mut live,
            authorization,
            control_id,
            &owner,
            &profile_id,
            now,
        )?;
        self.record(
            BrowserAuditDecision::ControlReleased,
            &owner,
            &profile_id,
            now,
        )?;
        return_to_agent(&mut live);
        Ok(())
    }

    /// Runs one action for the controlling user.
    ///
    /// # Errors
    ///
    /// `control_invalid` unless the caller holds the session's live control
    /// lease, plus the usual action errors.
    pub fn user_action(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        control_id: &BrowserControlId,
        action: &UserAction,
        cancellation: &CancellationToken,
    ) -> Result<BrowserResponse, BrowserError> {
        if !action.valid() {
            return Err(BrowserError::invalid_request());
        }
        let actor = Actor::User(control_id);
        let page = match action {
            UserAction::Snapshot {} => {
                let snapshot =
                    self.user_snapshot(authorization, session_id, control_id, cancellation)?;
                return Ok(BrowserResponse::AccessibilitySnapshot { snapshot });
            }
            UserAction::Navigate { url } => {
                let url = NavigationUrl::parse(url)?;
                self.act(
                    authorization,
                    session_id,
                    actor,
                    None,
                    (
                        BrowserAuditDecision::NavigateAuthorized,
                        ActionKind::Navigation,
                    ),
                    cancellation,
                    |process, _target| process.navigate(&url, cancellation),
                )?
            }
            UserAction::Click { element_id } => self.act(
                authorization,
                session_id,
                actor,
                Some(ElementAction {
                    element_id,
                    roles: None,
                }),
                (
                    BrowserAuditDecision::ClickAuthorized,
                    ActionKind::Interaction,
                ),
                cancellation,
                |process, target| process.click(target, cancellation),
            )?,
            UserAction::TypeText { element_id, text } => self.act(
                authorization,
                session_id,
                actor,
                Some(ElementAction {
                    element_id,
                    roles: Some(&TYPEABLE_ROLES),
                }),
                (
                    BrowserAuditDecision::TypeAuthorized,
                    ActionKind::Interaction,
                ),
                cancellation,
                |process, target| process.type_text(target, text, cancellation),
            )?,
            UserAction::SelectOption { element_id, option } => self.act(
                authorization,
                session_id,
                actor,
                Some(ElementAction {
                    element_id,
                    roles: Some(&SELECTABLE_ROLES),
                }),
                (
                    BrowserAuditDecision::SelectAuthorized,
                    ActionKind::Interaction,
                ),
                cancellation,
                |process, target| process.select_option(target, option, cancellation),
            )?,
        };
        Ok(page.into_response())
    }

    fn user_snapshot(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        control_id: &BrowserControlId,
        cancellation: &CancellationToken,
    ) -> Result<AccessibilitySnapshot, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.takeover_session(authorization, &owner, session_id, now)?;
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        let expires = self.user_gate(
            &mut live,
            authorization,
            control_id,
            &owner,
            &profile_id,
            now,
        )?;
        self.record(
            BrowserAuditDecision::SnapshotAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let epoch = live.epoch;
        let (snapshot, state, generation) = self.prepare_snapshot(
            &mut live,
            session_id,
            SnapshotBinding::Control(control_id.clone()),
            epoch,
            now,
            expires,
            cancellation,
        )?;
        live.generation = generation;
        live.snapshot = Some(state);
        Ok(snapshot)
    }

    /// A user's control lasts the configured TTL and never outlives the
    /// user's own credential.
    fn control_expiry(&self, authorization: &AuthorizationContext, now: u64) -> u64 {
        now.saturating_add(self.limits.control_ttl_ms)
            .min(authorization.credential_expires_at_unix_ms().unwrap_or(now))
    }

    /// Finds a session in a policy-listed user's workspace. The user need
    /// not be the session's run; tenant and workspace must match.
    fn takeover_session(
        &self,
        authorization: &AuthorizationContext,
        owner: &SessionOwner,
        session_id: &BrowserSessionId,
        now: u64,
    ) -> Result<(String, SharedSession), BrowserError> {
        let own_profile = owner.profile_scope().profile_id();
        if !self
            .takeover
            .as_ref()
            .is_some_and(|policy| policy.permits(authorization))
        {
            self.record(BrowserAuditDecision::Denied, owner, &own_profile, now)?;
            return Err(BrowserError::takeover_denied());
        }
        let found = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_error| BrowserError::browser_unavailable())?;
            sessions
                .get(session_id)
                .filter(|session| {
                    session.owner.tenant() == owner.tenant()
                        && session.owner.workspace() == owner.workspace()
                })
                .map(|session| (session.profile_id.clone(), session.live.clone()))
        };
        match found {
            Some((profile_id, Some(live))) => Ok((profile_id, live)),
            Some((_profile_id, None)) => Err(BrowserError::conflict()),
            None => {
                self.record(BrowserAuditDecision::Denied, owner, &own_profile, now)?;
                Err(BrowserError::not_found())
            }
        }
    }

    /// Reverts an expired user lease to the agent, auditing the expiry first.
    fn expire_control(
        &self,
        live: &mut LiveSession,
        profile_id: &str,
        now: u64,
    ) -> Result<(), BrowserError> {
        if let Controller::User(control) = &live.controller
            && now >= control.expires_at_unix_ms
        {
            let owner = control.owner.clone();
            self.record(
                BrowserAuditDecision::ControlExpired,
                &owner,
                profile_id,
                now,
            )?;
            return_to_agent(live);
        }
        Ok(())
    }

    /// The agent may act only while no user holds an unexpired lease.
    fn agent_gate(
        &self,
        live: &mut LiveSession,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
    ) -> Result<(), BrowserError> {
        self.expire_control(live, profile_id, now)?;
        if matches!(live.controller, Controller::User(_)) {
            self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
            return Err(BrowserError::control_held_by_user());
        }
        Ok(())
    }

    /// The caller must hold the session's live control lease, as the same
    /// principal, tenant, and workspace. Returns the lease expiry.
    fn user_gate(
        &self,
        live: &mut LiveSession,
        authorization: &AuthorizationContext,
        control_id: &BrowserControlId,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
    ) -> Result<u64, BrowserError> {
        self.expire_control(live, profile_id, now)?;
        match &live.controller {
            Controller::User(control)
                if control.control_id == *control_id
                    && control.principal == authorization.principal()
                    && control.owner.tenant() == owner.tenant()
                    && control.owner.workspace() == owner.workspace() =>
            {
                Ok(control.expires_at_unix_ms)
            }
            _ => {
                self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
                Err(BrowserError::control_invalid())
            }
        }
    }

    /// Reports every download the session has seen, after collecting new
    /// browser events and retrying quarantined publications.
    ///
    /// # Errors
    ///
    /// The usual identity, lease, control, and audit failures.
    pub fn list_downloads(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<DownloadSummary>, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared) = self.owned_session(&owner, session_id, now)?;
        self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        self.agent_gate(&mut live, &owner, &profile_id, now)?;
        self.collect_downloads(
            &mut live,
            authorization,
            &owner,
            &profile_id,
            now,
            cancellation,
        )?;
        Ok(live.downloads.iter().map(DownloadRecord::summary).collect())
    }

    /// Applies new download events and retries quarantined publications.
    /// Returns the downloads whose state changed.
    fn collect_downloads(
        &self,
        live: &mut LiveSession,
        authorization: &AuthorizationContext,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<Vec<DownloadSummary>, BrowserError> {
        let Some(gate) = live.download_gate.clone() else {
            return Ok(Vec::new());
        };
        let mut changed = Vec::new();
        for event in live.process.take_download_events(cancellation) {
            let index = match &event {
                DownloadEvent::Started { guid, origin } => {
                    if live.downloads.len() >= crate::MAX_SESSION_DOWNLOADS {
                        discard(gate.directory(), guid);
                        continue;
                    }
                    let download_id = format!(
                        "bdl_{}",
                        crate::model::digest_fields(
                            "tahiti-browser-download-v1",
                            &[owner.tenant(), owner.workspace(), profile_id, guid],
                        )
                    );
                    live.downloads.push(DownloadRecord {
                        download_id,
                        guid: guid.clone(),
                        origin: origin.clone().unwrap_or_else(|| "unknown".to_owned()),
                        state: DownloadState::Downloading,
                    });
                    let record = live
                        .downloads
                        .last()
                        .ok_or_else(BrowserError::browser_unavailable)?;
                    self.record_download(
                        BrowserAuditDecision::DownloadStarted,
                        owner,
                        profile_id,
                        now,
                        record,
                    )?;
                    live.downloads.len() - 1
                }
                DownloadEvent::Blocked { guid, reason } => {
                    discard(gate.directory(), guid);
                    let Some(index) = live
                        .downloads
                        .iter()
                        .position(|record| record.guid == *guid)
                    else {
                        continue;
                    };
                    live.downloads[index].state = DownloadState::Blocked {
                        reason: block_reason(*reason).to_owned(),
                    };
                    self.record_download(
                        BrowserAuditDecision::DownloadBlocked,
                        owner,
                        profile_id,
                        now,
                        &live.downloads[index],
                    )?;
                    index
                }
                DownloadEvent::Completed { guid } => {
                    let Some(index) = live.downloads.iter().position(|record| {
                        record.guid == *guid && record.state == DownloadState::Downloading
                    }) else {
                        discard(gate.directory(), guid);
                        continue;
                    };
                    self.publish_download(
                        &gate,
                        &mut live.downloads[index],
                        authorization,
                        owner,
                        profile_id,
                        now,
                        cancellation,
                    )?;
                    index
                }
            };
            changed.push(index);
        }
        for index in 0..live.downloads.len() {
            if retryable(&live.downloads[index].state) {
                self.publish_download(
                    &gate,
                    &mut live.downloads[index],
                    authorization,
                    owner,
                    profile_id,
                    now,
                    cancellation,
                )?;
                changed.push(index);
            }
        }
        changed.sort_unstable();
        changed.dedup();
        Ok(changed
            .into_iter()
            .map(|index| live.downloads[index].summary())
            .collect())
    }

    /// Hands one completed download to the artifact boundary. The raw file
    /// is kept only while a retry is pending.
    #[allow(clippy::too_many_arguments)]
    fn publish_download(
        &self,
        gate: &DownloadGate,
        record: &mut DownloadRecord,
        authorization: &AuthorizationContext,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserError> {
        let Some(publisher) = self.downloads.as_ref().map(BrowserDownloads::publisher) else {
            return Ok(());
        };
        let Some(digest) = read_download(gate.directory(), &record.guid, gate.max_bytes())
            .map(|bytes| sha256(&bytes))
        else {
            discard(gate.directory(), &record.guid);
            record.state = DownloadState::Blocked {
                reason: "invalid_file".to_owned(),
            };
            return self.record_download(
                BrowserAuditDecision::DownloadBlocked,
                owner,
                profile_id,
                now,
                record,
            );
        };
        let outcome = publisher.publish(
            authorization,
            gate.directory(),
            &record.guid,
            &digest,
            &record.download_id,
            cancellation,
        );
        let decision = match outcome {
            Ok(artifact) => {
                record.state = DownloadState::Published(artifact);
                BrowserAuditDecision::DownloadPublished
            }
            Err(error) => {
                record.state = classify(&error);
                match record.state {
                    DownloadState::Quarantined { .. } => BrowserAuditDecision::DownloadQuarantined,
                    _ => BrowserAuditDecision::DownloadBlocked,
                }
            }
        };
        if !retryable(&record.state) {
            discard(gate.directory(), &record.guid);
        }
        self.record_download(decision, owner, profile_id, now, record)
    }

    fn record_download(
        &self,
        decision: BrowserAuditDecision,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
        record: &DownloadRecord,
    ) -> Result<(), BrowserError> {
        let artifact_id = match &record.state {
            DownloadState::Published(artifact) => Some(artifact.artifact_id()),
            _ => None,
        };
        self.audit
            .record(
                &BrowserAuditEvent::new(decision, owner, profile_id, now)
                    .with_download(&record.download_id, artifact_id),
            )
            .map_err(|_error| BrowserError::audit_unavailable())
    }

    /// The shared action pipeline: identity, session ownership, live lease,
    /// element resolution and role, egress route, audit, then the action.
    #[allow(clippy::too_many_arguments)]
    fn act(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        actor: Actor<'_>,
        element: Option<ElementAction<'_>>,
        (decision, kind): (BrowserAuditDecision, ActionKind),
        cancellation: &CancellationToken,
        action: impl FnOnce(&mut dyn BrowserProcess, i64) -> Result<ActionReport, BrowserActionError>,
    ) -> Result<ActionResult, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, shared, lease) = match actor {
            Actor::Agent(lease_target) => {
                let (profile_id, shared) = self.owned_session(&owner, session_id, now)?;
                let lease =
                    self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
                (profile_id, shared, Some(lease))
            }
            Actor::User(_control) => {
                let (profile_id, shared) =
                    self.takeover_session(authorization, &owner, session_id, now)?;
                (profile_id, shared, None)
            }
        };
        let mut live = shared
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        let binding = match actor {
            Actor::Agent(lease_target) => {
                self.agent_gate(&mut live, &owner, &profile_id, now)?;
                SnapshotBinding::lease(lease_target)
            }
            Actor::User(control) => {
                self.user_gate(&mut live, authorization, control, &owner, &profile_id, now)?;
                SnapshotBinding::Control(control.clone())
            }
        };
        let mut backend_node_id = 0;
        if let Some(element) = element {
            let target = self.resolve_locked(
                &mut live,
                &binding,
                element.element_id,
                &owner,
                &profile_id,
                now,
                cancellation,
            )?;
            if element
                .roles
                .is_some_and(|roles| !roles.contains(&target.role.as_str()))
            {
                self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
                return Err(BrowserError::element_not_actionable());
            }
            backend_node_id = target.backend_node_id;
        }
        // The agent installs its lease's egress route; a controlling user
        // uses whatever route the session already has, and its traffic fails
        // closed at the bridge when there is none.
        if let (Actor::Agent(lease_target), Some(lease)) = (actor, lease.as_ref())
            && let Err(error) =
                self.ensure_route(&live.bridge, authorization, lease_target, lease, now)
        {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(error);
        }
        self.record(decision, &owner, &profile_id, now)?;
        require_not_cancelled(cancellation)?;
        live.bridge.take_refusal();
        let outcome = action(live.process.as_mut(), backend_node_id);
        let refusal = live.bridge.take_refusal();
        let denial = classify_outcome(outcome, refusal, kind, cancellation)?;
        if denial == Some(BrowserError::element_expired()) {
            live.snapshot = None;
        }
        let downloads = self.collect_downloads(
            &mut live,
            authorization,
            &owner,
            &profile_id,
            now,
            cancellation,
        )?;
        if let Some(error) = denial {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(error);
        }
        let page = live
            .process
            .page_metadata(cancellation)
            .map_err(|_error| BrowserError::action_uncertain())?;
        Ok(ActionResult { page, downloads })
    }

    /// Installs the lease's egress route on the session bridge unless a
    /// fresh route for the same lease is already in place.
    fn ensure_route(
        &self,
        bridge: &EgressBridge,
        authorization: &AuthorizationContext,
        lease_target: &LeaseTarget,
        lease: &Lease,
        now: u64,
    ) -> Result<(), BrowserError> {
        let fresh = bridge.route_lease().is_some_and(|(lease_id, expires)| {
            lease_id == lease_target.lease_id()
                && expires > now.saturating_add(ROUTE_REFRESH_MARGIN_MS)
        });
        if fresh {
            return Ok(());
        }
        let egress = self
            .egress
            .as_ref()
            .ok_or_else(BrowserError::egress_unavailable)?;
        let mut route = egress
            .route(authorization, lease_target)
            .map_err(|_error| BrowserError::egress_unavailable())?;
        route.expires_at_unix_ms = route.expires_at_unix_ms.min(lease.expires_at_unix_ms);
        bridge
            .install(lease_target.lease_id(), &route)
            .ok_or_else(BrowserError::egress_unavailable)
    }

    /// Resolves an element ID against the locked session's latest snapshot.
    #[allow(clippy::too_many_arguments)]
    fn resolve_locked(
        &self,
        live: &mut LiveSession,
        binding: &SnapshotBinding,
        element_id: &BrowserElementId,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<ElementTarget, BrowserError> {
        let candidate = live
            .snapshot
            .as_ref()
            .filter(|state| {
                state.binding == *binding
                    && state.epoch == live.epoch
                    && now < state.expires_at_unix_ms
            })
            .and_then(|state| {
                state
                    .elements
                    .get(element_id)
                    .map(|target| (state.document_id.clone(), target.clone()))
            });
        let Some((document_id, target)) = candidate else {
            self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
            return Err(BrowserError::element_expired());
        };
        let current = live
            .process
            .document_id(cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))?;
        if current != document_id {
            live.snapshot = None;
            self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
            return Err(BrowserError::element_expired());
        }
        Ok(target)
    }

    /// Loads a trusted fixture document into a caller-owned session.
    ///
    /// Test-only: never reachable through `BrowserRequest`.
    ///
    /// # Errors
    ///
    /// Fails on oversized fixtures, foreign sessions, or browser failure.
    #[cfg(feature = "test-fixtures")]
    pub fn load_fixture_document(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        html: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), BrowserError> {
        if html.len() > MAX_FIXTURE_BYTES {
            return Err(BrowserError::invalid_request());
        }
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (_profile_id, live) = self.owned_session(&owner, session_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        live.process
            .load_fixture_document(html, cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))
    }

    fn verified_lease(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
    ) -> Result<Lease, BrowserError> {
        let error = match self.leases.active_lease(authorization, target) {
            Ok(lease)
                if lease.lease_id == target.lease_id()
                    && lease.sandbox_id == target.sandbox_id()
                    && lease.expires_at_unix_ms > now =>
            {
                return Ok(lease);
            }
            Ok(_mismatch) => BrowserError::lease_invalid(),
            // Only definitive ownership/staleness answers are lease denials; any
            // other manager error (including unexpected InvalidRequest for an
            // already-validated target) is uncertainty, which also denies.
            Err(error) => match error.code() {
                ManagerErrorCode::NotFound
                | ManagerErrorCode::StaleLease
                | ManagerErrorCode::Conflict
                | ManagerErrorCode::ExpiredAuthorization => BrowserError::lease_invalid(),
                _ => BrowserError::lease_unavailable(),
            },
        };
        self.record(BrowserAuditDecision::Denied, owner, profile_id, now)?;
        Err(error)
    }

    fn authorized(
        &self,
        authorization: &AuthorizationContext,
        cancellation: &CancellationToken,
    ) -> Result<(SessionOwner, u64), BrowserError> {
        require_not_cancelled(cancellation)?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| BrowserError::clock_unavailable())?;
        match authorization.credential_expires_at_unix_ms() {
            Some(expires) if expires > now => {
                Ok((SessionOwner::from_authorization(authorization), now))
            }
            _ => Err(BrowserError::identity_expired()),
        }
    }

    fn reserve(
        &self,
        owner: &SessionOwner,
        profile_id: &str,
        session_id: &BrowserSessionId,
    ) -> Result<Reservation<'_>, BrowserError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        if sessions
            .values()
            .any(|session| session.profile_id == profile_id)
            || sessions.contains_key(session_id)
        {
            return Err(BrowserError::conflict());
        }
        if sessions.len() >= self.limits.max_sessions {
            return Err(BrowserError::capacity_exceeded());
        }
        sessions.insert(
            session_id.clone(),
            Session {
                owner: owner.clone(),
                profile_id: profile_id.to_owned(),
                live: None,
            },
        );
        Ok(Reservation {
            sessions: &self.sessions,
            session_id: session_id.clone(),
            armed: true,
        })
    }

    fn owned_session(
        &self,
        owner: &SessionOwner,
        session_id: &BrowserSessionId,
        now: u64,
    ) -> Result<(String, SharedSession), BrowserError> {
        let found = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_error| BrowserError::browser_unavailable())?;
            sessions
                .get(session_id)
                .filter(|session| session.owner == *owner)
                .map(|session| (session.profile_id.clone(), session.live.clone()))
        };
        match found {
            Some((profile_id, Some(live))) => Ok((profile_id, live)),
            Some((_profile_id, None)) => Err(BrowserError::conflict()),
            None => {
                let own_profile = owner.profile_scope().profile_id();
                self.record(BrowserAuditDecision::Denied, owner, &own_profile, now)?;
                Err(BrowserError::not_found())
            }
        }
    }

    fn record(
        &self,
        decision: BrowserAuditDecision,
        owner: &SessionOwner,
        profile_id: &str,
        now: u64,
    ) -> Result<(), BrowserError> {
        self.audit
            .record(&BrowserAuditEvent::new(decision, owner, profile_id, now))
            .map_err(|_error| BrowserError::audit_unavailable())
    }
}

impl<L, S, P, K> Drop for BrowserBroker<L, S, P, K>
where
    L: BrowserLauncher,
    S: BrowserProfileStore,
    P: BrowserProfileKeyProvider,
    K: Clock,
{
    fn drop(&mut self) {
        let sessions = match self.sessions.get_mut() {
            Ok(sessions) => mem::take(sessions),
            Err(poisoned) => mem::take(poisoned.into_inner()),
        };
        for (session_id, session) in sessions {
            if let Some(live) = session.live {
                if let Ok(mut live) = live.lock() {
                    let _ignored = live.process.terminate();
                    remove_download_directory(live.download_gate.as_ref());
                }
                let _ignored = self.store.release(&session.profile_id, session_id.as_str());
            }
        }
    }
}

impl<L, S, P, K> fmt::Debug for BrowserBroker<L, S, P, K>
where
    L: BrowserLauncher,
    S: BrowserProfileStore,
    P: BrowserProfileKeyProvider,
    K: Clock,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserBroker { redacted: true }")
    }
}

/// Removes a starting session unless its browser was committed.
struct Reservation<'a> {
    sessions: &'a Sessions,
    session_id: BrowserSessionId,
    armed: bool,
}

impl Reservation<'_> {
    fn commit(
        mut self,
        mut process: Box<dyn BrowserProcess>,
        bridge: EgressBridge,
        gate: Option<DownloadGate>,
    ) -> Result<(), BrowserError> {
        let Ok(mut sessions) = self.sessions.lock() else {
            let _ignored = process.terminate();
            return Err(BrowserError::browser_unavailable());
        };
        let Some(session) = sessions.get_mut(&self.session_id) else {
            let _ignored = process.terminate();
            return Err(BrowserError::browser_unavailable());
        };
        session.live = Some(Arc::new(Mutex::new(LiveSession {
            process,
            bridge,
            generation: 0,
            snapshot: None,
            controller: Controller::Agent,
            epoch: 0,
            download_gate: gate,
            downloads: Vec::new(),
        })));
        self.armed = false;
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut sessions) = self.sessions.lock()
        {
            sessions.remove(&self.session_id);
        }
    }
}

/// Releases an acquired profile unless the started session took ownership.
struct ProfileHold<'a, S: BrowserProfileStore> {
    store: &'a S,
    profile_id: &'a str,
    session_id: &'a BrowserSessionId,
    armed: bool,
}

impl<S: BrowserProfileStore> ProfileHold<'_, S> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl<S: BrowserProfileStore> Drop for ProfileHold<'_, S> {
    fn drop(&mut self) {
        if self.armed {
            let _ignored = self
                .store
                .release(self.profile_id, self.session_id.as_str());
        }
    }
}

fn record_matches(
    record: &BrowserProfileRecord,
    desired: &BrowserProfileRecord,
    scope: &ProfileScope,
) -> bool {
    record.profile_id() == scope.profile_id()
        && record.owner_binding() == scope.owner_binding()
        && record.key_reference() == desired.key_reference()
        && record.encrypted_at_rest()
        && !record.abandoned()
}

/// Maps a credential-broker execution failure to the browser's stable codes.
fn autofill_error(
    error: &tahiti_broker::BrokerExecutionError,
    rejection: Option<FillRejection>,
) -> BrowserError {
    match (error.code(), rejection) {
        (BrokerExecutionErrorCode::ConnectorRejected, Some(FillRejection::NotActionable)) => {
            BrowserError::element_not_actionable()
        }
        (BrokerExecutionErrorCode::ConnectorRejected, Some(FillRejection::Stale)) => {
            BrowserError::element_expired()
        }
        (BrokerExecutionErrorCode::ConnectorRejected | BrokerExecutionErrorCode::Revoked, _) => {
            BrowserError::autofill_denied()
        }
        (
            BrokerExecutionErrorCode::CredentialUnavailable
            | BrokerExecutionErrorCode::CredentialRefreshFailed
            | BrokerExecutionErrorCode::TokenInvalid,
            _,
        ) => BrowserError::credential_unavailable(),
        (BrokerExecutionErrorCode::Cancelled, _) => BrowserError::cancelled(),
        _ if error.retry_safety() == BrokerRetrySafety::Unsafe => BrowserError::action_uncertain(),
        _ => BrowserError::autofill_unavailable(),
    }
}

/// Maps a browser action's outcome to a stable denial, or to an immediate
/// error when the outcome is a failure rather than a policy refusal.
fn classify_outcome(
    outcome: Result<ActionReport, BrowserActionError>,
    refusal: Option<Refusal>,
    kind: ActionKind,
    cancellation: &CancellationToken,
) -> Result<Option<BrowserError>, BrowserError> {
    Ok(match outcome {
        Ok(report) if report.popups_blocked() > 0 => Some(BrowserError::popup_denied()),
        Ok(_report) => None,
        Err(BrowserActionError::NavigationDenied) => Some(BrowserError::navigation_denied()),
        Err(BrowserActionError::NavigationFailed) if refusal == Some(Refusal::Denied) => {
            Some(BrowserError::navigation_denied())
        }
        Err(BrowserActionError::NavigationFailed) => {
            return Err(cancelled_or(
                cancellation,
                BrowserError::navigation_failed(),
            ));
        }
        Err(BrowserActionError::ElementStale) => Some(BrowserError::element_expired()),
        Err(BrowserActionError::NotActionable) => Some(BrowserError::element_not_actionable()),
        Err(BrowserActionError::Unavailable) => {
            return Err(cancelled_or(
                cancellation,
                match kind {
                    ActionKind::Navigation => BrowserError::browser_unavailable(),
                    ActionKind::Interaction => BrowserError::action_uncertain(),
                },
            ));
        }
    })
}

/// Control returns to the agent with a new epoch and no live element IDs.
fn return_to_agent(live: &mut LiveSession) {
    live.controller = Controller::Agent;
    live.epoch += 1;
    live.snapshot = None;
}

/// Removes a session's private download directory and everything in it.
/// `remove_dir_all` never follows links out of the directory.
fn remove_download_directory(gate: Option<&DownloadGate>) {
    if let Some(gate) = gate {
        let _ignored = std::fs::remove_dir_all(gate.directory());
    }
}

fn lease_target(lease_id: &str, sandbox_id: &str) -> Result<LeaseTarget, BrowserError> {
    LeaseTarget::new(lease_id, sandbox_id).map_err(|_error| BrowserError::invalid_request())
}

fn require_not_cancelled(cancellation: &CancellationToken) -> Result<(), BrowserError> {
    if cancellation.is_cancelled() {
        return Err(BrowserError::cancelled());
    }
    Ok(())
}

fn cancelled_or(cancellation: &CancellationToken, error: BrowserError) -> BrowserError {
    if cancellation.is_cancelled() {
        BrowserError::cancelled()
    } else {
        error
    }
}
