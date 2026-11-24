use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tahiti_auth::AuthorizationContext;
use tahiti_protocol::{Lease, ProtocolVersion, SandboxSpec, SandboxState, SandboxStatus, Validate};

use crate::{
    ManagerError,
    audit::StoredAudit,
    input::{validate_duration, validate_idempotency_key, validate_identifiers},
};

/// Version 3 adds the commit generation the rollback anchor binds (#146).
pub(crate) const STATE_VERSION: u16 = 3;
/// Version 2 keys sandbox records by owning tenant, workspace, and sandbox
/// ID, without a generation. It is migrated on open at generation 0.
const UNNUMBERED_STATE_VERSION: u16 = 2;
/// Version 1 keyed sandbox records by sandbox ID alone, shared by every
/// tenant. It is migrated on open, never read as version 2.
const UNSCOPED_STATE_VERSION: u16 = 1;
pub(crate) const MAX_RECORDS: usize = 10_000;
pub(crate) const MAX_IDEMPOTENCY_RECORDS: usize = 10_000;
pub const IDEMPOTENCY_RETENTION_MS: u64 = 86_400_000;
pub const MAX_RECONCILE_ATTEMPTS: u8 = 3;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedState {
    pub version: u16,
    /// Counts commits: every saved snapshot has a higher generation than
    /// the one before it (#146).
    #[serde(default)]
    pub generation: u64,
    pub records: BTreeMap<String, Record>,
    #[serde(default)]
    pub idempotency: BTreeMap<String, IdempotencyRecord>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            generation: 0,
            records: BTreeMap::new(),
            idempotency: BTreeMap::new(),
        }
    }
}

impl PersistedState {
    /// Decodes a snapshot. A version-2 snapshot gains generation 0, and a
    /// version-1 snapshot is also re-keyed by owning workspace; `true` says
    /// it was migrated, so the caller commits the new version.
    ///
    /// # Errors
    ///
    /// Fails closed on malformed, inconsistent, or unknown-version state.
    pub fn decode(bytes: &[u8]) -> Result<(Self, bool), ManagerError> {
        let state: Self =
            serde_json::from_slice(bytes).map_err(|_error| ManagerError::persistence())?;
        match state.version {
            STATE_VERSION => {
                state.validate()?;
                Ok((state, false))
            }
            UNNUMBERED_STATE_VERSION if state.generation == 0 => {
                let numbered = Self {
                    version: STATE_VERSION,
                    ..state
                };
                numbered.validate()?;
                Ok((numbered, true))
            }
            UNSCOPED_STATE_VERSION if state.generation == 0 => Ok((state.scope_records()?, true)),
            _ => Err(ManagerError::persistence()),
        }
    }

    /// Re-keys every version-1 record by its owner's workspace. Version 1
    /// held each sandbox ID once, so no two records can share a new key; a
    /// record filed under another ID than its own is refused.
    fn scope_records(self) -> Result<Self, ManagerError> {
        let mut records = BTreeMap::new();
        for (sandbox_id, record) in self.records {
            if sandbox_id != record.sandbox_id {
                return Err(ManagerError::persistence());
            }
            let key = record_key(&record.owner, &record.sandbox_id);
            if records.insert(key, record).is_some() {
                return Err(ManagerError::persistence());
            }
        }
        let scoped = Self {
            version: STATE_VERSION,
            generation: 0,
            records,
            idempotency: self.idempotency,
        };
        scoped.validate()?;
        Ok(scoped)
    }

    pub fn validate(&self) -> Result<(), ManagerError> {
        if self.version != STATE_VERSION
            || self.records.len() > MAX_RECORDS
            || self.idempotency.len() > MAX_IDEMPOTENCY_RECORDS
        {
            return Err(ManagerError::persistence());
        }
        for (key, record) in &self.records {
            record.validate(key)?;
        }
        for (scope, record) in &self.idempotency {
            record.validate(scope)?;
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestFingerprint {
    pub lease_id: String,
    pub spec: SandboxSpec,
    pub duration_ms: u64,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdempotencyOutcomeKind {
    Acquired,
    Conflict,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdempotencyOutcome {
    pub kind: IdempotencyOutcomeKind,
    pub lease: Option<Lease>,
}

impl IdempotencyOutcome {
    pub fn acquired(lease: Lease) -> Self {
        Self {
            kind: IdempotencyOutcomeKind::Acquired,
            lease: Some(lease),
        }
    }

    pub const fn conflict() -> Self {
        Self {
            kind: IdempotencyOutcomeKind::Conflict,
            lease: None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdempotencyRecord {
    pub owner: Owner,
    pub idempotency_key: String,
    pub fingerprint: RequestFingerprint,
    pub outcome: IdempotencyOutcome,
    pub retain_until_unix_ms: u64,
}

impl IdempotencyRecord {
    fn validate(&self, scope: &str) -> Result<(), ManagerError> {
        validate_idempotency_key(&self.idempotency_key)
            .map_err(|_error| ManagerError::persistence())?;
        validate_identifiers(
            &self.fingerprint.lease_id,
            &self.fingerprint.spec.sandbox_id,
        )
        .map_err(|_error| ManagerError::persistence())?;
        self.fingerprint
            .spec
            .validate()
            .map_err(|_error| ManagerError::persistence())?;
        validate_duration(self.fingerprint.duration_ms)
            .map_err(|_error| ManagerError::persistence())?;
        if !self.owner.is_valid()
            || self.retain_until_unix_ms == 0
            || scope != idempotency_scope(&self.owner, &self.idempotency_key)
        {
            return Err(ManagerError::persistence());
        }
        validate_outcome(self)
    }
}

fn validate_outcome(record: &IdempotencyRecord) -> Result<(), ManagerError> {
    match (record.outcome.kind, &record.outcome.lease) {
        (IdempotencyOutcomeKind::Acquired, Some(lease)) => {
            lease
                .validate()
                .map_err(|_error| ManagerError::persistence())?;
            if lease.lease_id != record.fingerprint.lease_id
                || lease.sandbox_id != record.fingerprint.spec.sandbox_id
            {
                return Err(ManagerError::persistence());
            }
        }
        (IdempotencyOutcomeKind::Conflict, None) => {}
        _ => return Err(ManagerError::persistence()),
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub owner: Owner,
    pub lease_id: String,
    pub sandbox_id: String,
    pub expires_at_unix_ms: u64,
    pub lease_state: LeaseState,
    #[serde(default)]
    pub pause_state: PauseState,
    pub sandbox_state: SandboxState,
    pub audit: StoredAudit,
    #[serde(default)]
    pub cleanup: CleanupProgress,
}

impl Record {
    fn validate(&self, key: &str) -> Result<(), ManagerError> {
        if !self.owner.is_valid()
            || key != record_key(&self.owner, &self.sandbox_id)
            || self.expires_at_unix_ms == 0
            || self.cleanup.attempts > MAX_RECONCILE_ATTEMPTS
        {
            return Err(ManagerError::persistence());
        }
        validate_identifiers(&self.lease_id, &self.sandbox_id)
            .map_err(|_error| ManagerError::persistence())?;
        match self.pause_state {
            PauseState::Running => {}
            PauseState::Pausing
                if self.lease_state == LeaseState::Released && !self.cleanup.complete => {}
            PauseState::Paused
                if self.lease_state == LeaseState::Released
                    && self.cleanup.complete
                    && self.sandbox_state == SandboxState::Stopped => {}
            PauseState::Pausing | PauseState::Paused => {
                return Err(ManagerError::persistence());
            }
        }
        SandboxStatus {
            version: ProtocolVersion::current(),
            sandbox_id: self.sandbox_id.clone(),
            state: self.sandbox_state,
        }
        .validate()
        .map_err(|_error| ManagerError::persistence())
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CleanupProgress {
    pub attempts: u8,
    pub complete: bool,
    pub last_failed: bool,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LeaseState {
    Active,
    Released,
    Expired,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PauseState {
    #[default]
    Running,
    Pausing,
    Paused,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    tenant: String,
    workspace: String,
    run: String,
}

impl Owner {
    pub fn is_valid(&self) -> bool {
        [&self.tenant, &self.workspace, &self.run]
            .into_iter()
            .all(|value| {
                SandboxStatus {
                    version: ProtocolVersion::current(),
                    sandbox_id: value.clone(),
                    state: SandboxState::Pending,
                }
                .validate()
                .is_ok()
            })
    }

    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    pub fn run(&self) -> &str {
        &self.run
    }

    pub fn same_workspace(&self, other: &Self) -> bool {
        self.tenant == other.tenant && self.workspace == other.workspace
    }
}

/// The key of a sandbox record: the sandbox ID within its owner's tenant and
/// workspace. Identifiers never contain `:`, so the key is unambiguous.
pub(crate) fn record_key(owner: &Owner, sandbox_id: &str) -> String {
    workspace_record_key(&owner.tenant, &owner.workspace, sandbox_id)
}

pub(crate) fn workspace_record_key(tenant: &str, workspace: &str, sandbox_id: &str) -> String {
    format!("{tenant}:{workspace}:{sandbox_id}")
}

pub(crate) fn idempotency_scope(owner: &Owner, key: &str) -> String {
    format!("{}:{}:{key}", owner.tenant, owner.workspace)
}

impl From<&AuthorizationContext> for Owner {
    fn from(context: &AuthorizationContext) -> Self {
        Self {
            tenant: context.tenant().to_owned(),
            workspace: context.workspace().to_owned(),
            run: context.run().to_owned(),
        }
    }
}
