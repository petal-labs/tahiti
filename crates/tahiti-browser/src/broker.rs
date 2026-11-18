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

use crate::{
    AccessibilitySnapshot, ActionReport, BrowserActionError, BrowserAuditDecision,
    BrowserAuditEvent, BrowserAuditSink, BrowserEgressProvider, BrowserElementId, BrowserError,
    BrowserLauncher, BrowserLeaseVerifier, BrowserProcess, BrowserProfileKeyProvider,
    BrowserProfileRecord, BrowserProfileStore, BrowserRequest, BrowserResponse, BrowserSessionId,
    LaunchSpec, NavigationUrl, PageMetadata, ProfileStoreErrorCode,
    api::{valid_option_label, valid_typed_text},
    egress_bridge::{EgressBridge, Refusal},
    model::{ProfileScope, SessionOwner},
    snapshot::{self, ElementTarget, SnapshotBuildError},
};

const DEFAULT_MAX_SESSIONS: usize = 16;
const MAX_SESSIONS: usize = 256;
const DEFAULT_SNAPSHOT_TTL_MS: u64 = 30_000;
const MIN_SNAPSHOT_TTL_MS: u64 = 1_000;
const MAX_SNAPSHOT_TTL_MS: u64 = 300_000;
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
}

impl Default for BrowserLimits {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            snapshot_ttl_ms: DEFAULT_SNAPSHOT_TTL_MS,
        }
    }
}

/// Element IDs from the most recent snapshot and everything they are bound to.
struct SnapshotState {
    lease_id: String,
    sandbox_id: String,
    document_id: String,
    expires_at_unix_ms: u64,
    elements: BTreeMap<BrowserElementId, ElementTarget>,
}

struct LiveSession {
    process: Box<dyn BrowserProcess>,
    bridge: EgressBridge,
    generation: u64,
    snapshot: Option<SnapshotState>,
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

type SharedSession = Arc<Mutex<LiveSession>>;

struct Session {
    owner: SessionOwner,
    profile_id: String,
    /// `None` while the session is reserved and its browser is starting.
    live: Option<SharedSession>,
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
            limits,
            sessions: Mutex::new(BTreeMap::new()),
            sequence: AtomicU64::new(0),
        }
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
                Ok(BrowserResponse::ActionCompleted { page })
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
                Ok(BrowserResponse::ActionCompleted { page })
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
                Ok(BrowserResponse::ActionCompleted { page })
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
                Ok(BrowserResponse::ActionCompleted { page })
            }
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
        reservation.commit(process, bridge)?;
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
        self.record(
            BrowserAuditDecision::MetadataAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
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
        let terminated = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())
            .and_then(|mut live| {
                live.snapshot = None;
                live.process
                    .terminate()
                    .map_err(|_error| BrowserError::browser_unavailable())
            });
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
        self.record(
            BrowserAuditDecision::SnapshotAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        let tree = live
            .process
            .accessibility_tree(cancellation)
            .map_err(|_error| cancelled_or(cancellation, BrowserError::browser_unavailable()))?;
        let generation = live.generation + 1;
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed).to_string();
        let generation_text = generation.to_string();
        let built = snapshot::build(&tree, |ordinal| {
            BrowserElementId::derive(&[
                session_id.as_str(),
                lease_target.lease_id(),
                tree.document_id(),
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
            .min(lease.expires_at_unix_ms);
        let elements = built.elements.iter().cloned().collect();
        live.generation = generation;
        live.snapshot = Some(SnapshotState {
            lease_id: lease_target.lease_id().to_owned(),
            sandbox_id: lease_target.sandbox_id().to_owned(),
            document_id: tree.document_id().to_owned(),
            expires_at_unix_ms,
            elements,
        });
        Ok(built.into_snapshot(generation, expires_at_unix_ms))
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
        let target = self.resolve_locked(
            &mut live,
            lease_target,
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
    ) -> Result<PageMetadata, BrowserError> {
        self.act(
            authorization,
            session_id,
            lease_target,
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
    ) -> Result<PageMetadata, BrowserError> {
        self.act(
            authorization,
            session_id,
            lease_target,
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
    ) -> Result<PageMetadata, BrowserError> {
        if !valid_typed_text(text) {
            return Err(BrowserError::invalid_request());
        }
        self.act(
            authorization,
            session_id,
            lease_target,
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
    ) -> Result<PageMetadata, BrowserError> {
        if !valid_option_label(option) {
            return Err(BrowserError::invalid_request());
        }
        self.act(
            authorization,
            session_id,
            lease_target,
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

    /// The shared action pipeline: identity, session ownership, live lease,
    /// element resolution and role, egress route, audit, then the action.
    #[allow(clippy::too_many_arguments)]
    fn act(
        &self,
        authorization: &AuthorizationContext,
        session_id: &BrowserSessionId,
        lease_target: &LeaseTarget,
        element: Option<ElementAction<'_>>,
        (decision, kind): (BrowserAuditDecision, ActionKind),
        cancellation: &CancellationToken,
        action: impl FnOnce(&mut dyn BrowserProcess, i64) -> Result<ActionReport, BrowserActionError>,
    ) -> Result<PageMetadata, BrowserError> {
        let (owner, now) = self.authorized(authorization, cancellation)?;
        let (profile_id, live) = self.owned_session(&owner, session_id, now)?;
        let lease = self.verified_lease(authorization, lease_target, &owner, &profile_id, now)?;
        let mut live = live
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        let mut backend_node_id = 0;
        if let Some(element) = element {
            let target = self.resolve_locked(
                &mut live,
                lease_target,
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
        if let Err(error) =
            self.ensure_route(&live.bridge, authorization, lease_target, &lease, now)
        {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(error);
        }
        self.record(decision, &owner, &profile_id, now)?;
        require_not_cancelled(cancellation)?;
        live.bridge.take_refusal();
        let outcome = action(live.process.as_mut(), backend_node_id);
        let refusal = live.bridge.take_refusal();
        let denial = match outcome {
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
            Err(BrowserActionError::ElementStale) => {
                live.snapshot = None;
                Some(BrowserError::element_expired())
            }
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
        };
        if let Some(error) = denial {
            self.record(BrowserAuditDecision::Denied, &owner, &profile_id, now)?;
            return Err(error);
        }
        live.process
            .page_metadata(cancellation)
            .map_err(|_error| BrowserError::action_uncertain())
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
        lease_target: &LeaseTarget,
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
                state.lease_id == lease_target.lease_id()
                    && state.sandbox_id == lease_target.sandbox_id()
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
