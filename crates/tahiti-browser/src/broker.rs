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
use tahiti_manager::Clock;

use crate::{
    BrowserAuditDecision, BrowserAuditEvent, BrowserAuditSink, BrowserError, BrowserLauncher,
    BrowserProcess, BrowserProfileKeyProvider, BrowserProfileRecord, BrowserProfileStore,
    BrowserRequest, BrowserResponse, BrowserSessionId, LaunchSpec, PageMetadata,
    ProfileStoreErrorCode,
    model::{ProfileScope, SessionOwner},
};

const DEFAULT_MAX_SESSIONS: usize = 16;
const MAX_SESSIONS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserLimits {
    max_sessions: usize,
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
        Ok(Self { max_sessions })
    }
}

impl Default for BrowserLimits {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

type SharedProcess = Arc<Mutex<Box<dyn BrowserProcess>>>;

struct Session {
    owner: SessionOwner,
    profile_id: String,
    /// `None` while the session is reserved and its browser is starting.
    process: Option<SharedProcess>,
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
        limits: BrowserLimits,
    ) -> Self {
        Self {
            launcher,
            store,
            keys,
            clock,
            audit,
            limits,
            sessions: Mutex::new(BTreeMap::new()),
            sequence: AtomicU64::new(0),
        }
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
        let spec =
            LaunchSpec::new(mount.path()).map_err(|_error| BrowserError::profile_unavailable())?;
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
        reservation.commit(process)?;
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
        let (profile_id, process) = self.owned_session(&owner, session_id, now)?;
        self.record(
            BrowserAuditDecision::MetadataAuthorized,
            &owner,
            &profile_id,
            now,
        )?;
        let mut process = process
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())?;
        process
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
        let (profile_id, process) = self.owned_session(&owner, session_id, now)?;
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
        let terminated = process
            .lock()
            .map_err(|_error| BrowserError::browser_unavailable())
            .and_then(|mut process| {
                process
                    .terminate()
                    .map_err(|_error| BrowserError::browser_unavailable())
            });
        self.store
            .release(&profile_id, session_id.as_str())
            .map_err(|_error| BrowserError::profile_unavailable())?;
        terminated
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
                process: None,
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
    ) -> Result<(String, SharedProcess), BrowserError> {
        let found = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_error| BrowserError::browser_unavailable())?;
            sessions
                .get(session_id)
                .filter(|session| session.owner == *owner)
                .map(|session| (session.profile_id.clone(), session.process.clone()))
        };
        match found {
            Some((profile_id, Some(process))) => Ok((profile_id, process)),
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
            if let Some(process) = session.process {
                if let Ok(mut process) = process.lock() {
                    let _ignored = process.terminate();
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
    fn commit(mut self, mut process: Box<dyn BrowserProcess>) -> Result<(), BrowserError> {
        let Ok(mut sessions) = self.sessions.lock() else {
            let _ignored = process.terminate();
            return Err(BrowserError::browser_unavailable());
        };
        let Some(session) = sessions.get_mut(&self.session_id) else {
            let _ignored = process.terminate();
            return Err(BrowserError::browser_unavailable());
        };
        session.process = Some(Arc::new(Mutex::new(process)));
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
