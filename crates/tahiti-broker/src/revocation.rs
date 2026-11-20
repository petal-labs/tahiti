use std::{
    collections::BTreeSet,
    fmt,
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use tahiti_manager::Clock;

use crate::{
    RevocationAuditDecision, RevocationAuditEvent, RevocationAuditSink, RevocationError,
    RevocationStateStore, RevocationTargetKind,
};

pub const MAX_REVOKED_CONNECTORS: usize = 64;
pub const MAX_REVOKED_GRANTS: usize = 1_024;
pub const MAX_REVOCATION_STATE_BYTES: usize = 131_072;
const MAX_COMMIT_ATTEMPTS: usize = 8;
const REVOCATION_STATE_VERSION: u8 = 1;

pub trait RevocationChecker: Send + Sync {
    /// Checks fresh durable state for a revoked grant or connector.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for revocation or dependency uncertainty.
    fn check(&self, grant_id: &str, connector: &str) -> Result<(), RevocationError>;
}

pub struct RevocationRegistry<S, C> {
    store: S,
    clock: C,
    audit: Arc<dyn RevocationAuditSink>,
    mutation: Mutex<()>,
}

impl<S: RevocationStateStore, C> RevocationRegistry<S, C> {
    /// Opens and validates durable revocation state.
    ///
    /// # Errors
    ///
    /// Fails closed on unavailable, malformed, or oversized state.
    pub fn open(
        store: S,
        clock: C,
        audit: Arc<dyn RevocationAuditSink>,
    ) -> Result<Self, RevocationError> {
        load_state(&store)?;
        Ok(Self {
            store,
            clock,
            audit,
            mutation: Mutex::new(()),
        })
    }
}

impl<S: RevocationStateStore, C: Clock> RevocationRegistry<S, C> {
    /// Durably and idempotently revokes one connector.
    ///
    /// # Errors
    ///
    /// Fails closed on malformed input, clock, store, contention, or audit failure.
    pub fn revoke_connector(&self, connector: &str) -> Result<(), RevocationError> {
        validate_connector(connector)?;
        self.revoke(RevocationTargetKind::Connector, connector)
    }

    /// Durably and idempotently revokes one approval grant.
    ///
    /// # Errors
    ///
    /// Fails closed on malformed input, clock, store, contention, or audit failure.
    pub fn revoke_grant(&self, grant_id: &str) -> Result<(), RevocationError> {
        validate_grant_id(grant_id)?;
        self.revoke(RevocationTargetKind::Grant, grant_id)
    }

    /// Checks fresh durable state for a revoked grant or connector.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for revocation or dependency uncertainty.
    pub fn check(&self, grant_id: &str, connector: &str) -> Result<(), RevocationError> {
        <Self as RevocationChecker>::check(self, grant_id, connector)
    }

    fn revoke(&self, kind: RevocationTargetKind, target: &str) -> Result<(), RevocationError> {
        let now = self.now()?;
        let _guard = self
            .mutation
            .lock()
            .map_err(|_error| RevocationError::store_unavailable())?;
        for _attempt in 0..MAX_COMMIT_ATTEMPTS {
            let (snapshot, mut state) = load_state(&self.store)?;
            insert_target(&mut state, kind, target)?;
            let replacement = encode_state(&state)?;
            let committed = self
                .store
                .compare_and_swap(snapshot.as_deref(), &replacement)
                .map_err(|_error| RevocationError::store_unavailable())?;
            if committed {
                return self.record(&RevocationAuditEvent::new(
                    RevocationAuditDecision::Revoked,
                    kind,
                    target,
                    now,
                ));
            }
        }
        Err(RevocationError::store_unavailable())
    }

    fn now(&self) -> Result<u64, RevocationError> {
        self.clock
            .now_unix_ms()
            .map_err(|_error| RevocationError::clock_unavailable())
    }

    fn record(&self, event: &RevocationAuditEvent) -> Result<(), RevocationError> {
        self.audit
            .record(event)
            .map_err(|_error| RevocationError::audit_unavailable())
    }

    fn deny(
        &self,
        kind: RevocationTargetKind,
        target: &str,
        error: RevocationError,
    ) -> Result<(), RevocationError> {
        let now = self.now()?;
        self.record(&RevocationAuditEvent::new(
            RevocationAuditDecision::Denied,
            kind,
            target,
            now,
        ))?;
        Err(error)
    }
}

impl<S: RevocationStateStore, C: Clock> RevocationChecker for RevocationRegistry<S, C> {
    fn check(&self, grant_id: &str, connector: &str) -> Result<(), RevocationError> {
        validate_grant_id(grant_id)?;
        validate_connector(connector)?;
        let (_, state) = match load_state(&self.store) {
            Ok(state) => state,
            Err(error) => {
                return self.deny(RevocationTargetKind::Dependency, "state", error);
            }
        };
        if state.revoked_grants.contains(grant_id) {
            return self.deny(
                RevocationTargetKind::Grant,
                grant_id,
                RevocationError::revoked(),
            );
        }
        if state.revoked_connectors.contains(connector) {
            return self.deny(
                RevocationTargetKind::Connector,
                connector,
                RevocationError::revoked(),
            );
        }
        let now = self.now()?;
        self.record(&RevocationAuditEvent::new(
            RevocationAuditDecision::Allowed,
            RevocationTargetKind::Grant,
            grant_id,
            now,
        ))
    }
}

fn insert_target(
    state: &mut PersistedRevocationState,
    kind: RevocationTargetKind,
    target: &str,
) -> Result<(), RevocationError> {
    match kind {
        RevocationTargetKind::Connector => {
            state.revoked_connectors.insert(target.to_owned());
        }
        RevocationTargetKind::Grant => {
            state.revoked_grants.insert(target.to_owned());
        }
        RevocationTargetKind::Dependency => return Err(RevocationError::invalid_input()),
    }
    validate_counts(state)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRevocationState {
    version: u8,
    revoked_connectors: BTreeSet<String>,
    revoked_grants: BTreeSet<String>,
}

impl Default for PersistedRevocationState {
    fn default() -> Self {
        Self {
            version: REVOCATION_STATE_VERSION,
            revoked_connectors: BTreeSet::new(),
            revoked_grants: BTreeSet::new(),
        }
    }
}

fn load_state<S: RevocationStateStore>(
    store: &S,
) -> Result<(Option<Vec<u8>>, PersistedRevocationState), RevocationError> {
    let snapshot = store
        .load()
        .map_err(|_error| RevocationError::store_unavailable())?;
    let Some(bytes) = snapshot.as_deref() else {
        return Ok((None, PersistedRevocationState::default()));
    };
    if bytes.len() > MAX_REVOCATION_STATE_BYTES {
        return Err(RevocationError::configuration());
    }
    let state: PersistedRevocationState =
        serde_json::from_slice(bytes).map_err(|_error| RevocationError::configuration())?;
    validate_state(&state)?;
    Ok((snapshot, state))
}

fn validate_state(state: &PersistedRevocationState) -> Result<(), RevocationError> {
    if state.version != REVOCATION_STATE_VERSION {
        return Err(RevocationError::configuration());
    }
    validate_counts(state)?;
    for connector in &state.revoked_connectors {
        validate_connector(connector).map_err(|_error| RevocationError::configuration())?;
    }
    for grant in &state.revoked_grants {
        validate_grant_id(grant).map_err(|_error| RevocationError::configuration())?;
    }
    Ok(())
}

fn validate_counts(state: &PersistedRevocationState) -> Result<(), RevocationError> {
    if state.revoked_connectors.len() > MAX_REVOKED_CONNECTORS
        || state.revoked_grants.len() > MAX_REVOKED_GRANTS
    {
        return Err(RevocationError::configuration());
    }
    Ok(())
}

fn encode_state(state: &PersistedRevocationState) -> Result<Vec<u8>, RevocationError> {
    let bytes = serde_json::to_vec(state).map_err(|_error| RevocationError::store_unavailable())?;
    if bytes.len() > MAX_REVOCATION_STATE_BYTES {
        return Err(RevocationError::configuration());
    }
    Ok(bytes)
}

fn validate_grant_id(value: &str) -> Result<(), RevocationError> {
    let payload = value.strip_prefix("grant_");
    let valid = value.len() == 38
        && payload.is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    valid
        .then_some(())
        .ok_or_else(RevocationError::invalid_input)
}

fn validate_connector(value: &str) -> Result<(), RevocationError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        });
    valid
        .then_some(())
        .ok_or_else(RevocationError::invalid_input)
}

impl<S, C> fmt::Debug for RevocationRegistry<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RevocationRegistry { redacted: true }")
    }
}
