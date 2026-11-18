use std::fmt;

use serde::{Deserialize, Serialize};

use crate::state::Owner;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    Acquired,
    Renewed,
    Released,
    Expired,
    Transitioned,
    Reaped,
    Paused,
    Resumed,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredAudit {
    pub event: AuditEvent,
    pub recorded_at_unix_ms: u64,
}

#[derive(Clone, Eq, PartialEq)]
pub struct LeaseAudit {
    owner: Owner,
    lease_id: String,
    sandbox_id: String,
    event: AuditEvent,
    recorded_at_unix_ms: u64,
}

impl LeaseAudit {
    pub(crate) fn new(
        owner: Owner,
        lease_id: String,
        sandbox_id: String,
        stored: StoredAudit,
    ) -> Self {
        Self {
            owner,
            lease_id,
            sandbox_id,
            event: stored.event,
            recorded_at_unix_ms: stored.recorded_at_unix_ms,
        }
    }

    #[must_use]
    pub const fn event(&self) -> AuditEvent {
        self.event
    }

    #[must_use]
    pub const fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }

    #[must_use]
    pub fn is_bound(&self) -> bool {
        !self.lease_id.is_empty() && !self.sandbox_id.is_empty() && self.owner.is_valid()
    }
}

impl fmt::Debug for LeaseAudit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LeaseAudit { redacted: true }")
    }
}
