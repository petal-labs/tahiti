use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tahiti_auth::AuthorizationContext;
use tahiti_protocol::{ProtocolVersion, SandboxState, SandboxStatus, Validate};

use crate::{ManagerError, audit::StoredAudit, input::validate_identifiers};

pub(crate) const STATE_VERSION: u16 = 1;
pub(crate) const MAX_RECORDS: usize = 10_000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedState {
    pub version: u16,
    pub records: BTreeMap<String, Record>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            records: BTreeMap::new(),
        }
    }
}

impl PersistedState {
    pub fn validate(&self) -> Result<(), ManagerError> {
        if self.version != STATE_VERSION || self.records.len() > MAX_RECORDS {
            return Err(ManagerError::persistence());
        }
        for (sandbox_id, record) in &self.records {
            record.validate(sandbox_id)?;
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub owner: Owner,
    pub lease_id: String,
    pub sandbox_id: String,
    pub expires_at_unix_ms: u64,
    pub lease_state: LeaseState,
    pub sandbox_state: SandboxState,
    pub audit: StoredAudit,
}

impl Record {
    fn validate(&self, key: &str) -> Result<(), ManagerError> {
        if key != self.sandbox_id || self.expires_at_unix_ms == 0 || !self.owner.is_valid() {
            return Err(ManagerError::persistence());
        }
        validate_identifiers(&self.lease_id, &self.sandbox_id)
            .map_err(|_error| ManagerError::persistence())?;
        SandboxStatus {
            version: ProtocolVersion::current(),
            sandbox_id: self.sandbox_id.clone(),
            state: self.sandbox_state,
        }
        .validate()
        .map_err(|_error| ManagerError::persistence())
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LeaseState {
    Active,
    Released,
    Expired,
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
