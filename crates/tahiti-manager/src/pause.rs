use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_protocol::{Lease, ProtocolVersion, SandboxState};

use crate::{
    AuditEvent, Clock, LeaseManager, LeaseRequest, LeaseTarget, ManagerError,
    PauseResumeAuditDecision, PauseResumeAuditEvent, PauseResumeAuditSink, StateStore,
    audit::StoredAudit,
    state::{CleanupProgress, LeaseState, Owner, PauseState, record_key},
};

impl<S: StateStore, C: Clock> LeaseManager<S, C> {
    /// Persists a pause request and immediately revokes the active lease.
    ///
    /// Cleanup reconciliation must reclaim the compute before resume is allowed.
    ///
    /// # Errors
    ///
    /// Fails closed on stale identity, audit, cancellation, or persistence uncertainty.
    pub fn pause<A: PauseResumeAuditSink>(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        audit: &A,
        cancellation: &CancellationToken,
    ) -> Result<Lease, ManagerError> {
        require_not_cancelled(cancellation)?;
        let now = self.clock.now_unix_ms()?;
        validate_authorization(authorization, now)?;
        let key = record_key(&Owner::from(authorization), target.sandbox_id());
        let mut state = self.lock_state()?;
        let current = state
            .records
            .get(&key)
            .ok_or_else(ManagerError::not_found)?;
        validate_pause_target(current, authorization, target, now)?;
        let result = lease(
            target.lease_id(),
            target.sandbox_id(),
            current.expires_at_unix_ms,
        );
        record_decision(
            audit,
            PauseResumeAuditDecision::PauseAuthorized,
            authorization,
            target.sandbox_id(),
            target.lease_id(),
            now,
        )?;
        require_not_cancelled(cancellation)?;
        if current.pause_state != PauseState::Running {
            return Ok(result);
        }
        let mut next = state.clone();
        let record = next
            .records
            .get_mut(&key)
            .ok_or_else(ManagerError::not_found)?;
        record.lease_state = LeaseState::Released;
        record.pause_state = PauseState::Pausing;
        record.audit = stored_audit(AuditEvent::Paused, now);
        self.commit(&mut state, next)?;
        Ok(result)
    }

    /// Creates a fresh live lease only after paused compute was reclaimed.
    ///
    /// Exact retries return the one existing lease; competing requests conflict.
    ///
    /// # Errors
    ///
    /// Fails closed on expired authorization, incomplete cleanup, ownership,
    /// audit, cancellation, conflict, or persistence uncertainty.
    pub fn resume<A: PauseResumeAuditSink>(
        &self,
        authorization: &AuthorizationContext,
        request: &LeaseRequest,
        audit: &A,
        cancellation: &CancellationToken,
    ) -> Result<Lease, ManagerError> {
        require_not_cancelled(cancellation)?;
        let now = self.clock.now_unix_ms()?;
        validate_authorization(authorization, now)?;
        let owner = Owner::from(authorization);
        let key = record_key(&owner, request.sandbox_id());
        let mut state = self.lock_state()?;
        let current = state
            .records
            .get(&key)
            .ok_or_else(ManagerError::not_found)?;
        if !current.owner.same_workspace(&owner) {
            return Err(ManagerError::not_found());
        }
        if let Some(replay) = resume_replay(current, &owner, request, now)? {
            record_resume(audit, authorization, request, now)?;
            require_not_cancelled(cancellation)?;
            return Ok(replay);
        }
        if current.pause_state != PauseState::Paused
            || current.lease_state != LeaseState::Released
            || current.sandbox_state != SandboxState::Stopped
            || !current.cleanup.complete
            || state
                .records
                .values()
                .any(|record| record.lease_id == request.lease_id())
        {
            return Err(ManagerError::conflict());
        }
        let expires = now
            .checked_add(request.duration_ms())
            .filter(|value| *value > now)
            .ok_or_else(ManagerError::invalid_request)?;
        record_resume(audit, authorization, request, now)?;
        require_not_cancelled(cancellation)?;
        let mut next = state.clone();
        let record = next
            .records
            .get_mut(&key)
            .ok_or_else(ManagerError::not_found)?;
        record.owner = owner;
        request.lease_id().clone_into(&mut record.lease_id);
        record.expires_at_unix_ms = expires;
        record.lease_state = LeaseState::Active;
        record.pause_state = PauseState::Running;
        record.sandbox_state = SandboxState::Pending;
        record.cleanup = CleanupProgress::default();
        record.audit = stored_audit(AuditEvent::Resumed, now);
        self.commit(&mut state, next)?;
        Ok(lease(request.lease_id(), request.sandbox_id(), expires))
    }
}

fn validate_pause_target(
    record: &crate::state::Record,
    authorization: &AuthorizationContext,
    target: &LeaseTarget,
    now: u64,
) -> Result<(), ManagerError> {
    if record.owner != Owner::from(authorization) {
        return Err(ManagerError::not_found());
    }
    if record.lease_id != target.lease_id() {
        return Err(ManagerError::stale_lease());
    }
    if record.pause_state != PauseState::Running {
        return if record.lease_state == LeaseState::Released {
            Ok(())
        } else {
            Err(ManagerError::stale_lease())
        };
    }
    if record.lease_state != LeaseState::Active || record.expires_at_unix_ms <= now {
        return Err(ManagerError::stale_lease());
    }
    Ok(())
}

fn resume_replay(
    record: &crate::state::Record,
    owner: &Owner,
    request: &LeaseRequest,
    now: u64,
) -> Result<Option<Lease>, ManagerError> {
    if record.pause_state == PauseState::Running && record.lease_state == LeaseState::Active {
        if &record.owner == owner
            && record.lease_id == request.lease_id()
            && record.expires_at_unix_ms > now
        {
            return Ok(Some(lease(
                request.lease_id(),
                request.sandbox_id(),
                record.expires_at_unix_ms,
            )));
        }
        return Err(ManagerError::conflict());
    }
    Ok(None)
}

fn record_resume<A: PauseResumeAuditSink>(
    audit: &A,
    authorization: &AuthorizationContext,
    request: &LeaseRequest,
    now: u64,
) -> Result<(), ManagerError> {
    record_decision(
        audit,
        PauseResumeAuditDecision::ResumeAuthorized,
        authorization,
        request.sandbox_id(),
        request.lease_id(),
        now,
    )
}

fn record_decision<A: PauseResumeAuditSink>(
    audit: &A,
    decision: PauseResumeAuditDecision,
    authorization: &AuthorizationContext,
    sandbox_id: &str,
    lease_id: &str,
    now: u64,
) -> Result<(), ManagerError> {
    audit
        .record(&PauseResumeAuditEvent::new(
            decision,
            authorization.tenant(),
            authorization.workspace(),
            sandbox_id,
            lease_id,
            now,
        ))
        .map_err(|_error| ManagerError::audit())
}

fn validate_authorization(
    authorization: &AuthorizationContext,
    now: u64,
) -> Result<(), ManagerError> {
    match authorization.credential_expires_at_unix_ms() {
        Some(expires_at) if expires_at > now => Ok(()),
        Some(_) | None => Err(ManagerError::expired_authorization()),
    }
}

fn require_not_cancelled(cancellation: &CancellationToken) -> Result<(), ManagerError> {
    if cancellation.is_cancelled() {
        return Err(ManagerError::cancelled());
    }
    Ok(())
}

fn lease(lease_id: &str, sandbox_id: &str, expires_at_unix_ms: u64) -> Lease {
    Lease {
        version: ProtocolVersion::current(),
        lease_id: lease_id.to_owned(),
        sandbox_id: sandbox_id.to_owned(),
        expires_at_unix_ms,
    }
}

fn stored_audit(event: AuditEvent, recorded_at_unix_ms: u64) -> StoredAudit {
    StoredAudit {
        event,
        recorded_at_unix_ms,
    }
}
