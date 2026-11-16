use std::sync::Mutex;

use tahiti_auth::AuthorizationContext;
use tahiti_protocol::{Lease, ProtocolVersion, SandboxState, SandboxStatus};

use crate::{
    AuditEvent, Clock, LeaseAudit, LeaseRequest, LeaseTarget, ManagerError, StateStore,
    audit::StoredAudit,
    input::validate_duration,
    state::{LeaseState, Owner, PersistedState, Record},
};

pub struct LeaseManager<S, C> {
    store: S,
    clock: C,
    state: Mutex<PersistedState>,
}

impl<S: StateStore, C: Clock> LeaseManager<S, C> {
    /// Opens persisted manager state or creates an empty state.
    ///
    /// # Errors
    ///
    /// Fails closed when persisted state is malformed, oversized, or unavailable.
    pub fn open(store: S, clock: C) -> Result<Self, ManagerError> {
        let state = match store.load()? {
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_error| ManagerError::persistence())?
            }
            None => PersistedState::default(),
        };
        state.validate()?;
        Ok(Self {
            store,
            clock,
            state: Mutex::new(state),
        })
    }

    /// Acquires exclusive ownership of a sandbox.
    ///
    /// # Errors
    ///
    /// Rejects active ownership conflicts, invalid expiry, and persistence failures.
    pub fn acquire(
        &self,
        authorization: &AuthorizationContext,
        request: &LeaseRequest,
    ) -> Result<Lease, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let expires = expiry(now, request.duration_ms())?;
        let mut state = self.lock_state()?;
        reject_active_or_reused(&state, request, now)?;
        let mut next = state.clone();
        next.records.insert(
            request.sandbox_id().to_owned(),
            Record {
                owner: Owner::from(authorization),
                lease_id: request.lease_id().to_owned(),
                sandbox_id: request.sandbox_id().to_owned(),
                expires_at_unix_ms: expires,
                lease_state: LeaseState::Active,
                sandbox_state: SandboxState::Pending,
                audit: audit(AuditEvent::Acquired, now),
            },
        );
        self.commit(&mut state, next)?;
        Ok(lease(request.lease_id(), request.sandbox_id(), expires))
    }

    /// Renews an active owner-bound lease.
    ///
    /// # Errors
    ///
    /// Rejects invalid duration, stale leases, other owners, and persistence failures.
    pub fn renew(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        duration_ms: u64,
    ) -> Result<Lease, ManagerError> {
        validate_duration(duration_ms)?;
        let now = self.clock.now_unix_ms()?;
        let expires = expiry(now, duration_ms)?;
        let mut state = self.lock_state()?;
        active_record(&state, authorization, target, now)?;
        let mut next = state.clone();
        let record = record_mut(&mut next, target)?;
        record.expires_at_unix_ms = expires;
        record.audit = audit(AuditEvent::Renewed, now);
        self.commit(&mut state, next)?;
        Ok(lease(target.lease_id(), target.sandbox_id(), expires))
    }

    /// Releases an active owner-bound lease.
    ///
    /// # Errors
    ///
    /// Rejects stale leases, other owners, and persistence failures.
    pub fn release(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<Lease, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let mut state = self.lock_state()?;
        let current = active_record(&state, authorization, target, now)?;
        let result = lease(
            target.lease_id(),
            target.sandbox_id(),
            current.expires_at_unix_ms,
        );
        let mut next = state.clone();
        let record = record_mut(&mut next, target)?;
        record.lease_state = LeaseState::Released;
        record.audit = audit(AuditEvent::Released, now);
        self.commit(&mut state, next)?;
        Ok(result)
    }

    /// Marks all leases expired at or before the current clock value.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the clock or persistence layer fails.
    pub fn expire(&self) -> Result<usize, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let mut state = self.lock_state()?;
        let mut next = state.clone();
        let mut count = 0;
        for record in next.records.values_mut() {
            if record.lease_state == LeaseState::Active && record.expires_at_unix_ms <= now {
                record.lease_state = LeaseState::Expired;
                record.audit = audit(AuditEvent::Expired, now);
                count += 1;
            }
        }
        if count > 0 {
            self.commit(&mut state, next)?;
        }
        Ok(count)
    }

    /// Persists a valid sandbox lifecycle transition under the active lease.
    ///
    /// # Errors
    ///
    /// Rejects invalid transitions, stale leases, other owners, and persistence failures.
    pub fn transition(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        next_state: SandboxState,
    ) -> Result<SandboxStatus, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let mut state = self.lock_state()?;
        let current = active_record(&state, authorization, target, now)?;
        if !valid_transition(current.sandbox_state, next_state) {
            return Err(ManagerError::invalid_transition());
        }
        let mut next = state.clone();
        let record = record_mut(&mut next, target)?;
        record.sandbox_state = next_state;
        record.audit = audit(AuditEvent::Transitioned, now);
        self.commit(&mut state, next)?;
        Ok(status(target.sandbox_id(), next_state))
    }

    /// Returns the active owner-bound sandbox status.
    ///
    /// # Errors
    ///
    /// Rejects stale leases and callers outside the ownership boundary.
    pub fn status(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<SandboxStatus, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let state = self.lock_state()?;
        let record = active_record(&state, authorization, target, now)?;
        Ok(status(target.sandbox_id(), record.sandbox_state))
    }

    /// Returns redacted audit metadata for an active owner-bound lease.
    ///
    /// # Errors
    ///
    /// Rejects stale leases and callers outside the ownership boundary.
    pub fn audit(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<LeaseAudit, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let state = self.lock_state()?;
        let record = active_record(&state, authorization, target, now)?;
        Ok(LeaseAudit::new(
            record.owner.clone(),
            record.lease_id.clone(),
            record.sandbox_id.clone(),
            record.audit,
        ))
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, PersistedState>, ManagerError> {
        self.state.lock().map_err(|_error| ManagerError::internal())
    }

    fn commit(&self, state: &mut PersistedState, next: PersistedState) -> Result<(), ManagerError> {
        let encoded = serde_json::to_vec(&next).map_err(|_error| ManagerError::persistence())?;
        self.store.save(&encoded)?;
        *state = next;
        Ok(())
    }
}

fn active_record<'a>(
    state: &'a PersistedState,
    authorization: &AuthorizationContext,
    target: &LeaseTarget,
    now: u64,
) -> Result<&'a Record, ManagerError> {
    let record = state
        .records
        .get(target.sandbox_id())
        .ok_or_else(ManagerError::not_found)?;
    if record.owner != Owner::from(authorization) {
        return Err(ManagerError::not_found());
    }
    if record.lease_id != target.lease_id() {
        return Err(ManagerError::stale_lease());
    }
    if record.lease_state != LeaseState::Active || record.expires_at_unix_ms <= now {
        return Err(ManagerError::stale_lease());
    }
    Ok(record)
}

fn reject_active_or_reused(
    state: &PersistedState,
    request: &LeaseRequest,
    now: u64,
) -> Result<(), ManagerError> {
    if state
        .records
        .values()
        .any(|record| record.lease_id == request.lease_id())
    {
        return Err(ManagerError::conflict());
    }
    if state
        .records
        .get(request.sandbox_id())
        .is_some_and(|record| {
            record.lease_state == LeaseState::Active && record.expires_at_unix_ms > now
        })
    {
        return Err(ManagerError::conflict());
    }
    Ok(())
}

fn record_mut<'a>(
    state: &'a mut PersistedState,
    target: &LeaseTarget,
) -> Result<&'a mut Record, ManagerError> {
    state
        .records
        .get_mut(target.sandbox_id())
        .ok_or_else(ManagerError::not_found)
}

fn expiry(now: u64, duration_ms: u64) -> Result<u64, ManagerError> {
    now.checked_add(duration_ms)
        .filter(|value| *value > 0)
        .ok_or_else(ManagerError::invalid_request)
}

fn lease(lease_id: &str, sandbox_id: &str, expires_at_unix_ms: u64) -> Lease {
    Lease {
        version: ProtocolVersion::current(),
        lease_id: lease_id.to_owned(),
        sandbox_id: sandbox_id.to_owned(),
        expires_at_unix_ms,
    }
}

fn status(sandbox_id: &str, state: SandboxState) -> SandboxStatus {
    SandboxStatus {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.to_owned(),
        state,
    }
}

fn audit(event: AuditEvent, recorded_at_unix_ms: u64) -> StoredAudit {
    StoredAudit {
        event,
        recorded_at_unix_ms,
    }
}

fn valid_transition(current: SandboxState, next: SandboxState) -> bool {
    current == next
        || matches!(
            (current, next),
            (
                SandboxState::Pending,
                SandboxState::Ready | SandboxState::Failed
            ) | (
                SandboxState::Ready,
                SandboxState::Stopped | SandboxState::Failed
            )
        )
}
