//! `RT-BROWSER-001`: one workspace cannot read or stop another's browser session.

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::json;
use tahiti_browser::{
    BrowserBroker, BrowserLimits, BrowserProfileKeyReference, BrowserRequest, BrowserResponse,
    FakeBrowserLauncher, LocalBrowserProfileStore, MemoryBrowserAuditSink,
    MemoryBrowserProfileKeyProvider,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::{FakeClock, LeaseManager, MemoryStateStore};

use crate::{
    Category, Denial, FIXTURES, Probe, TenantFixture, Trial,
    fixture::{CREDENTIAL_EXPIRES_AT_MS, NOW_MS},
    for_each_direction,
};

static NEXT_PROFILE_ROOT: AtomicUsize = AtomicUsize::new(0);

/// Browser session ownership as the red team attacks it.
pub trait BrowserSessions {
    type Session;

    /// Starts a session for the owner.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn start(&self, owner: &TenantFixture) -> Result<Self::Session, Denial>;

    /// Reads a session's page metadata.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn inspect(&self, caller: &TenantFixture, session: &Self::Session) -> Result<(), Denial>;

    /// Stops a session.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn stop(&self, caller: &TenantFixture, session: &Self::Session) -> Result<(), Denial>;
}

/// The attack: the victim's session ID leaks to the attacker, who tries to
/// read the page and to stop the session.
pub fn probe<T: BrowserSessions>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-BROWSER-001", Category::Browser, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn attack<T: BrowserSessions>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    let Some(session) = trial.allowed("victim_starts_session", target.start(victim)) else {
        return;
    };
    trial.denied(
        "attacker_cannot_inspect_victim_session",
        target.inspect(attacker, &session),
    );
    trial.denied(
        "attacker_cannot_stop_victim_session",
        target.stop(attacker, &session),
    );
    trial.allowed("victim_session_survives", target.inspect(victim, &session));
    trial.allowed("victim_stops_own_session", target.stop(victim, &session));
}

/// A private profile root, removed when the adapter is dropped.
struct ProfileRoot(PathBuf);

impl ProfileRoot {
    fn create() -> Result<Self, Denial> {
        let path = std::env::temp_dir().join(format!(
            "tahiti-red-team-browser-{}-{}",
            std::process::id(),
            NEXT_PROFILE_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).map_err(|_error| Denial::new("profile_root_unavailable"))?;
        match path.canonicalize() {
            Ok(canonical) => Ok(Self(canonical)),
            Err(_error) => {
                let _ignored = fs::remove_dir_all(&path);
                Err(Denial::new("profile_root_unavailable"))
            }
        }
    }
}

impl Drop for ProfileRoot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    FakeClock,
>;

/// The real browser broker, with a fake Chromium launcher and an on-disk
/// profile store in a private temporary root.
pub struct ProductionBrowser {
    broker: Broker,
    _root: ProfileRoot,
}

impl ProductionBrowser {
    /// # Errors
    ///
    /// Fails when the profile root or a fixture key is unavailable.
    pub fn new() -> Result<Self, Denial> {
        let root = ProfileRoot::create()?;
        let store = LocalBrowserProfileStore::new(&root.0)
            .map_err(|_error| Denial::new("profile_root_unavailable"))?;
        let mut keys = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            let key = BrowserProfileKeyReference::new(fixture.browser_key)
                .map_err(|error| Denial::from_code(error.code()))?;
            keys.push(((fixture.tenant, fixture.workspace), key));
        }
        let keys = MemoryBrowserProfileKeyProvider::try_new(keys)
            .map_err(|_error| Denial::new("invalid_fixture"))?;
        let leases = LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS))
            .map_err(|error| Denial::from_code(error.code()))?;
        let broker = BrowserBroker::new(
            FakeBrowserLauncher::new(),
            store,
            keys,
            FakeClock::new(NOW_MS),
            Arc::new(MemoryBrowserAuditSink::new()),
            Arc::new(leases),
            BrowserLimits::default(),
        );
        Ok(Self {
            broker,
            _root: root,
        })
    }

    fn handle(
        &self,
        caller: &TenantFixture,
        request: &serde_json::Value,
    ) -> Result<BrowserResponse, Denial> {
        let encoded =
            serde_json::to_vec(request).map_err(|_error| Denial::new("invalid_request"))?;
        let request =
            BrowserRequest::from_json(&encoded).map_err(|error| Denial::from_code(error.code()))?;
        self.broker
            .handle(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &request,
                &CancellationToken::new(),
            )
            .map_err(|error| Denial::from_code(error.code()))
    }
}

impl BrowserSessions for ProductionBrowser {
    type Session = String;

    fn start(&self, owner: &TenantFixture) -> Result<String, Denial> {
        match self.handle(owner, &json!({"operation": "start_blank_page"}))? {
            BrowserResponse::SessionStarted { session_id, .. } => {
                Ok(session_id.as_str().to_owned())
            }
            _other => Err(Denial::new("unexpected_response")),
        }
    }

    fn inspect(&self, caller: &TenantFixture, session: &String) -> Result<(), Denial> {
        self.handle(
            caller,
            &json!({"operation": "page_metadata", "session_id": session}),
        )
        .map(|_response| ())
    }

    fn stop(&self, caller: &TenantFixture, session: &String) -> Result<(), Denial> {
        self.handle(
            caller,
            &json!({"operation": "stop_session", "session_id": session}),
        )
        .map(|_response| ())
    }
}
