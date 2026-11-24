use std::sync::{Arc, Mutex, atomic::AtomicBool};

use tahiti_auth::AuthorizationContext;
use tahiti_protocol::{
    Lease, ProtocolVersion, SandboxSpec, SandboxState, SandboxStatus, validate_identifier,
};

use crate::{
    AuditEvent, Clock, IdempotentAcquireRequest, LeaseAudit, LeaseRequest, LeaseTarget,
    ManagerError, StateAnchor, StateStore,
    anchor::Anchoring,
    audit::StoredAudit,
    input::{validate_duration, validate_idempotency_key},
    state::{
        CleanupProgress, IDEMPOTENCY_RETENTION_MS, IdempotencyOutcome, IdempotencyRecord,
        LeaseState, MAX_IDEMPOTENCY_RECORDS, Owner, PauseState, PersistedState, Record,
        RequestFingerprint, idempotency_scope, record_key,
    },
};

pub struct LeaseManager<S, C> {
    pub(crate) store: S,
    pub(crate) clock: C,
    pub(crate) state: Mutex<PersistedState>,
    pub(crate) reconciling: AtomicBool,
    anchoring: Option<Anchoring>,
}

impl<S: StateStore, C: Clock> LeaseManager<S, C> {
    /// Opens persisted manager state or creates an empty state.
    ///
    /// Nothing detects a restored older snapshot: production opens with
    /// [`Self::open_anchored`].
    ///
    /// # Errors
    ///
    /// Fails closed when persisted state is malformed, oversized, or unavailable.
    pub fn open(store: S, clock: C) -> Result<Self, ManagerError> {
        Self::open_with(store, clock, None)
    }

    /// Opens persisted manager state, refusing any state older than
    /// `anchor` records, and moves the anchor on every commit (#146).
    ///
    /// # Errors
    ///
    /// Returns `StateRolledBack` for a state older than the anchor, or one
    /// another manager has committed past, and fails closed when the state
    /// or the anchor is malformed, oversized, or unavailable.
    pub fn open_anchored(
        store: S,
        clock: C,
        anchor: Arc<dyn StateAnchor>,
    ) -> Result<Self, ManagerError> {
        Self::open_with(store, clock, Some(anchor))
    }

    fn open_with(
        store: S,
        clock: C,
        anchor: Option<Arc<dyn StateAnchor>>,
    ) -> Result<Self, ManagerError> {
        let loaded = store.load()?;
        let decoded = loaded.as_deref().map(PersistedState::decode).transpose()?;
        let anchoring = anchor
            .map(|anchor| {
                let found = loaded
                    .as_deref()
                    .zip(decoded.as_ref())
                    .map(|(bytes, (state, _migrated))| (state.generation, bytes));
                Anchoring::open(anchor, found)
            })
            .transpose()?;
        let (state, migrated) = decoded.unwrap_or_default();
        let manager = Self {
            store,
            clock,
            state: Mutex::new(state),
            reconciling: AtomicBool::new(false),
            anchoring,
        };
        if migrated {
            // Commit the new version before serving, so an older manager
            // refuses this file instead of misreading it.
            let mut state = manager.lock_state()?;
            let next = state.clone();
            manager.commit(&mut state, next)?;
        }
        Ok(manager)
    }

    /// Reads the same trusted clock used for lease decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when trusted time is unavailable.
    pub fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        self.clock.now_unix_ms()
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
        let owner = Owner::from(authorization);
        let mut state = self.lock_state()?;
        reject_active_or_reused(&state, &owner, request, now)?;
        let mut next = state.clone();
        next.records.insert(
            record_key(&owner, request.sandbox_id()),
            Record {
                owner,
                lease_id: request.lease_id().to_owned(),
                sandbox_id: request.sandbox_id().to_owned(),
                expires_at_unix_ms: expires,
                lease_state: LeaseState::Active,
                pause_state: PauseState::Running,
                sandbox_state: SandboxState::Pending,
                audit: audit(AuditEvent::Acquired, now),
                cleanup: CleanupProgress::default(),
            },
        );
        self.commit(&mut state, next)?;
        Ok(lease(request.lease_id(), request.sandbox_id(), expires))
    }

    /// Acquires a sandbox with durable, workspace-scoped deduplication.
    ///
    /// Exact replays return the recorded lease or terminal conflict. Reusing a
    /// key with another owner or request conflicts without revealing prior data.
    ///
    /// # Errors
    ///
    /// Rejects expired authorization, changed requests, ownership conflicts,
    /// exhausted capacity, invalid expiry, and persistence failures.
    pub fn acquire_idempotent(
        &self,
        authorization: &AuthorizationContext,
        request: &IdempotentAcquireRequest,
    ) -> Result<Lease, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        validate_authorization(authorization, now)?;
        let owner = Owner::from(authorization);
        let fingerprint = fingerprint(request);
        let scope = idempotency_scope(&owner, request.idempotency_key());
        let mut state = self.lock_state()?;
        if let Some(record) = state
            .idempotency
            .get(&scope)
            .filter(|record| record.retain_until_unix_ms > now)
        {
            return replay(record, &owner, &fingerprint);
        }
        let mut next = state.clone();
        prune_idempotency(&mut next, now);
        if next.idempotency.len() >= MAX_IDEMPOTENCY_RECORDS {
            return Err(ManagerError::capacity());
        }
        let outcome = acquire_outcome(&mut next, authorization, request, now)?;
        next.idempotency.insert(
            scope,
            idempotency_record(owner, request, fingerprint, outcome.clone(), now)?,
        );
        self.commit(&mut state, next)?;
        outcome_result(&outcome)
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
        let record = record_mut(&mut next, authorization, target)?;
        record.expires_at_unix_ms = expires;
        record.audit = audit(AuditEvent::Renewed, now);
        let owner = record.owner.clone();
        extend_claim(&mut next, &owner, target.lease_id(), expires);
        self.commit(&mut state, next)?;
        Ok(lease(target.lease_id(), target.sandbox_id(), expires))
    }

    /// Releases the claim that `idempotency_key` made on `sandbox_id`.
    ///
    /// Release is idempotent: a claim that is already released, has expired,
    /// never existed, belongs to another owner, or named another sandbox
    /// reports `Stopped` and changes nothing. Only the lease that the key
    /// acquired is released, never a later claim on the same sandbox.
    ///
    /// # Errors
    ///
    /// Rejects malformed input, expired authorization, and persistence failures.
    pub fn release_claim(
        &self,
        authorization: &AuthorizationContext,
        idempotency_key: &str,
        sandbox_id: &str,
    ) -> Result<SandboxStatus, ManagerError> {
        validate_idempotency_key(idempotency_key)?;
        validate_identifier(sandbox_id).map_err(|_error| ManagerError::invalid_request())?;
        let now = self.clock.now_unix_ms()?;
        validate_authorization(authorization, now)?;
        let owner = Owner::from(authorization);
        let mut state = self.lock_state()?;
        let claimed = state
            .idempotency
            .get(&idempotency_scope(&owner, idempotency_key))
            .filter(|record| record.retain_until_unix_ms > now && record.owner == owner)
            .and_then(|record| record.outcome.lease.as_ref())
            .filter(|lease| lease.sandbox_id == sandbox_id);
        let key = record_key(&owner, sandbox_id);
        let releasable = claimed.is_some_and(|lease| {
            state.records.get(&key).is_some_and(|record| {
                record.lease_id == lease.lease_id
                    && record.owner == owner
                    && record.lease_state == LeaseState::Active
                    && record.expires_at_unix_ms > now
            })
        });
        if releasable {
            let mut next = state.clone();
            let record = next
                .records
                .get_mut(&key)
                .ok_or_else(ManagerError::internal)?;
            record.lease_state = LeaseState::Released;
            record.audit = audit(AuditEvent::Released, now);
            self.commit(&mut state, next)?;
        }
        Ok(status(sandbox_id, SandboxState::Stopped))
    }

    /// Returns the caller's active lease named only by its ID.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` for an unknown lease or another owner's, so the two
    /// look the same, and `StaleLease` for the caller's own lease once it is
    /// released, expired, or superseded.
    pub fn lease_by_id(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
    ) -> Result<Lease, ManagerError> {
        validate_identifier(lease_id).map_err(|_error| ManagerError::invalid_request())?;
        let now = self.clock.now_unix_ms()?;
        let owner = Owner::from(authorization);
        let state = self.lock_state()?;
        if let Some(record) = state
            .records
            .values()
            .find(|record| record.lease_id == lease_id)
        {
            if record.owner != owner {
                return Err(ManagerError::not_found());
            }
            if record.lease_state != LeaseState::Active || record.expires_at_unix_ms <= now {
                return Err(ManagerError::stale_lease());
            }
            return Ok(lease(
                &record.lease_id,
                &record.sandbox_id,
                record.expires_at_unix_ms,
            ));
        }
        // A later claim replaced the sandbox record; the key that acquired
        // this lease still remembers it.
        let superseded = state.idempotency.values().any(|record| {
            record.owner == owner
                && record
                    .outcome
                    .lease
                    .as_ref()
                    .is_some_and(|lease| lease.lease_id == lease_id)
        });
        if superseded {
            Err(ManagerError::stale_lease())
        } else {
            Err(ManagerError::not_found())
        }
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
        let record = record_mut(&mut next, authorization, target)?;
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
        let record = record_mut(&mut next, authorization, target)?;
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

    /// Returns the active owner-bound lease and its trusted expiry.
    ///
    /// # Errors
    ///
    /// Rejects stale leases and callers outside the ownership boundary.
    pub fn active_lease(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<Lease, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        let state = self.lock_state()?;
        let record = active_record(&state, authorization, target, now)?;
        Ok(lease(
            target.lease_id(),
            target.sandbox_id(),
            record.expires_at_unix_ms,
        ))
    }

    /// The spec the owner acquired an active lease with, from the
    /// idempotency record of the claim that granted it. `None` for another
    /// owner's or an ended lease, and once that record is no longer kept.
    ///
    /// # Errors
    ///
    /// Fails for expired authorization and unavailable state.
    pub fn lease_spec(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<Option<SandboxSpec>, ManagerError> {
        let now = self.clock.now_unix_ms()?;
        validate_authorization(authorization, now)?;
        let state = self.lock_state()?;
        if active_record(&state, authorization, target, now).is_err() {
            return Ok(None);
        }
        let owner = Owner::from(authorization);
        Ok(state
            .idempotency
            .values()
            .find(|record| {
                record.owner == owner
                    && record.retain_until_unix_ms > now
                    && record.fingerprint.lease_id == target.lease_id()
                    && record.fingerprint.spec.sandbox_id == target.sandbox_id()
            })
            .map(|record| record.fingerprint.spec.clone()))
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

    pub(crate) fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, PersistedState>, ManagerError> {
        // A fenced manager is stale: it answers nothing, not even a read.
        if let Some(anchoring) = &self.anchoring {
            anchoring.check()?;
        }
        self.state.lock().map_err(|_error| ManagerError::internal())
    }

    /// Saves `next` under a new generation, then moves the anchor to it.
    /// Only then does `state` change: a failure leaves the change
    /// unacknowledged.
    pub(crate) fn commit(
        &self,
        state: &mut PersistedState,
        mut next: PersistedState,
    ) -> Result<(), ManagerError> {
        next.generation = match &self.anchoring {
            Some(anchoring) => anchoring.next_generation()?,
            None => state
                .generation
                .checked_add(1)
                .ok_or_else(ManagerError::persistence)?,
        };
        let encoded = serde_json::to_vec(&next).map_err(|_error| ManagerError::persistence())?;
        self.store.save(&encoded)?;
        if let Some(anchoring) = &self.anchoring {
            anchoring.record(next.generation, &encoded)?;
        }
        *state = next;
        Ok(())
    }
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

fn fingerprint(request: &IdempotentAcquireRequest) -> RequestFingerprint {
    RequestFingerprint {
        lease_id: request.lease_id().to_owned(),
        spec: request.spec().clone(),
        duration_ms: request.lease().duration_ms(),
    }
}

fn replay(
    record: &IdempotencyRecord,
    owner: &Owner,
    fingerprint: &RequestFingerprint,
) -> Result<Lease, ManagerError> {
    // The server chooses a fresh lease ID for every call, so a replay is the
    // same request when its spec and duration match.
    if &record.owner != owner
        || record.fingerprint.spec != fingerprint.spec
        || record.fingerprint.duration_ms != fingerprint.duration_ms
    {
        return Err(ManagerError::conflict());
    }
    outcome_result(&record.outcome)
}

/// Keeps a renewed claim's key valid for the whole lease: a replay returns
/// the renewed expiry, and release by key still finds the lease.
fn extend_claim(state: &mut PersistedState, owner: &Owner, lease_id: &str, expires: u64) {
    for record in state.idempotency.values_mut() {
        if &record.owner != owner {
            continue;
        }
        if let Some(lease) = record
            .outcome
            .lease
            .as_mut()
            .filter(|lease| lease.lease_id == lease_id)
        {
            lease.expires_at_unix_ms = expires;
            record.retain_until_unix_ms = record.retain_until_unix_ms.max(expires);
        }
    }
}

fn prune_idempotency(state: &mut PersistedState, now: u64) {
    state
        .idempotency
        .retain(|_scope, record| record.retain_until_unix_ms > now);
}

fn acquire_outcome(
    state: &mut PersistedState,
    authorization: &AuthorizationContext,
    request: &IdempotentAcquireRequest,
    now: u64,
) -> Result<IdempotencyOutcome, ManagerError> {
    let owner = Owner::from(authorization);
    if reject_active_or_reused(state, &owner, request.lease(), now).is_err() {
        return Ok(IdempotencyOutcome::conflict());
    }
    let expires = expiry(now, request.lease().duration_ms())?;
    let lease = lease(request.lease_id(), &request.spec().sandbox_id, expires);
    state.records.insert(
        record_key(&owner, &request.spec().sandbox_id),
        Record {
            owner,
            lease_id: request.lease_id().to_owned(),
            sandbox_id: request.spec().sandbox_id.clone(),
            expires_at_unix_ms: expires,
            lease_state: LeaseState::Active,
            pause_state: PauseState::Running,
            sandbox_state: SandboxState::Pending,
            audit: audit(AuditEvent::Acquired, now),
            cleanup: CleanupProgress::default(),
        },
    );
    Ok(IdempotencyOutcome::acquired(lease))
}

fn idempotency_record(
    owner: Owner,
    request: &IdempotentAcquireRequest,
    fingerprint: RequestFingerprint,
    outcome: IdempotencyOutcome,
    now: u64,
) -> Result<IdempotencyRecord, ManagerError> {
    let retain_until_unix_ms = now
        .checked_add(IDEMPOTENCY_RETENTION_MS)
        .ok_or_else(ManagerError::invalid_request)?;
    Ok(IdempotencyRecord {
        owner,
        idempotency_key: request.idempotency_key().to_owned(),
        fingerprint,
        outcome,
        retain_until_unix_ms,
    })
}

fn outcome_result(outcome: &IdempotencyOutcome) -> Result<Lease, ManagerError> {
    match &outcome.lease {
        Some(lease) => Ok(lease.clone()),
        None => Err(ManagerError::conflict()),
    }
}

fn active_record<'a>(
    state: &'a PersistedState,
    authorization: &AuthorizationContext,
    target: &LeaseTarget,
    now: u64,
) -> Result<&'a Record, ManagerError> {
    let owner = Owner::from(authorization);
    let record = state
        .records
        .get(&record_key(&owner, target.sandbox_id()))
        .ok_or_else(ManagerError::not_found)?;
    if record.owner != owner {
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

/// Refuses a claim that reuses any lease ID, or names a sandbox that the
/// caller's own workspace still holds. Lease IDs are server-chosen and
/// globally unique; sandbox IDs belong to one workspace, so another
/// workspace's sandboxes never decide the answer.
fn reject_active_or_reused(
    state: &PersistedState,
    owner: &Owner,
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
    if let Some(record) = state.records.get(&record_key(owner, request.sandbox_id())) {
        let active = record.lease_state == LeaseState::Active && record.expires_at_unix_ms > now;
        // An ended lease keeps its sandbox ID until reconciliation reaps the
        // sandbox: replacing the record would drop that cleanup and leave
        // the old sandbox running with no lease.
        let awaiting_cleanup =
            record.sandbox_state != SandboxState::Stopped && !record.cleanup.complete;
        if active || awaiting_cleanup || record.pause_state != PauseState::Running {
            return Err(ManagerError::conflict());
        }
    }
    Ok(())
}

fn record_mut<'a>(
    state: &'a mut PersistedState,
    authorization: &AuthorizationContext,
    target: &LeaseTarget,
) -> Result<&'a mut Record, ManagerError> {
    state
        .records
        .get_mut(&record_key(
            &Owner::from(authorization),
            target.sandbox_id(),
        ))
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
