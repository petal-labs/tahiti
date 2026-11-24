use std::sync::atomic::Ordering;

use tahiti_driver::{CancellationToken, ReconcileDriver, ReconcileTarget};
use tahiti_protocol::{ProtocolVersion, SandboxState};

use crate::{
    AuditEvent, CleanupOutcome, CleanupReason, Clock, ExhaustedCleanup, LeaseManager,
    LifecycleAuditEvent, LifecycleAuditSink, ManagerError, StateStore,
    audit::StoredAudit,
    state::{LeaseState, MAX_RECONCILE_ATTEMPTS, PauseState, workspace_record_key},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileStatus {
    NoWork,
    Reaped,
    AlreadyAbsent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileReport {
    status: ReconcileStatus,
    attempt: u8,
}

impl ReconcileReport {
    #[must_use]
    pub const fn status(&self) -> ReconcileStatus {
        self.status
    }

    #[must_use]
    pub const fn attempt(&self) -> u8 {
        self.attempt
    }
}

/// What [`LeaseManager::clear_exhausted`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExhaustedCleanupStatus {
    /// Nothing was left to do: the named lease holds no record awaiting
    /// cleanup, because it was already cleared or never existed there.
    AlreadyClear,
    /// The resource was already gone, and the record is now cleared.
    AlreadyAbsent,
    /// The resource with the confirmed UID was deleted, and the record is
    /// now cleared.
    Reaped,
}

struct CleanupWork {
    target: ReconcileTarget,
    reason: CleanupReason,
    attempt: u8,
}

enum PreparedCleanup {
    NoWork,
    Exhausted,
    Work(CleanupWork),
}

impl<S: StateStore, C: Clock> LeaseManager<S, C> {
    /// Reconciles one deterministic expired or released sandbox.
    ///
    /// Progress is committed before driver calls. Cleanup is UID-bound and
    /// idempotent when the resource is already absent.
    ///
    /// # Errors
    ///
    /// Returns stable errors for audit failure, driver failure, persistence
    /// failure, concurrent reconciliation, or exhausted retries.
    pub async fn reconcile_once<D: ReconcileDriver, A: LifecycleAuditSink>(
        &self,
        driver: &D,
        audit: &A,
        cancellation: &CancellationToken,
    ) -> Result<ReconcileReport, ManagerError> {
        let _guard = self.begin_reconciliation()?;
        let now = self.clock.now_unix_ms()?;
        let work = match self.prepare_cleanup(now)? {
            PreparedCleanup::NoWork => return Ok(report(ReconcileStatus::NoWork, 0)),
            PreparedCleanup::Exhausted => return Err(ManagerError::retries_exhausted()),
            PreparedCleanup::Work(work) => work,
        };
        Self::emit(audit, &work, CleanupOutcome::Started, now)?;
        let observation = match driver.observe(&work.target, cancellation).await {
            Ok(observation) => observation,
            Err(_error) => return self.cleanup_failed(audit, &work, now),
        };
        let Some(observation) = observation else {
            Self::emit(audit, &work, CleanupOutcome::AlreadyAbsent, now)?;
            self.finish_cleanup(&work, now)?;
            return Ok(report(ReconcileStatus::AlreadyAbsent, work.attempt));
        };
        if driver
            .reap(&work.target, &observation, cancellation)
            .await
            .is_err()
        {
            return self.cleanup_failed(audit, &work, now);
        }
        Self::emit(audit, &work, CleanupOutcome::Reaped, now)?;
        self.finish_cleanup(&work, now)?;
        Ok(report(ReconcileStatus::Reaped, work.attempt))
    }

    /// Finishes a cleanup that exhausted its retries, so the sandbox ID can
    /// be leased again (#145). It is the operator's last step, after the
    /// cluster API is restored.
    ///
    /// The request names the tenant, workspace, sandbox, and lease, and is
    /// bound to that one record: any other lease, or the same sandbox ID
    /// under another tenant or workspace, is never read or changed. A
    /// resource that still runs is deleted only by the UID the operator
    /// confirmed. The lifecycle audit records the attempt before the
    /// cluster is called, and again with its outcome. It never runs
    /// alongside a reconciliation pass.
    ///
    /// # Errors
    ///
    /// `NotExhausted` for a live lease or a cleanup with retries left,
    /// `ResourceUnconfirmed` when the resource runs under another UID than
    /// the confirmed one, `Reconciliation` for a cluster failure or a pass
    /// already running, and `Audit` when the attempt cannot be recorded.
    /// The record stays reserved after any error.
    pub async fn clear_exhausted<D: ReconcileDriver, A: LifecycleAuditSink>(
        &self,
        request: &ExhaustedCleanup,
        driver: &D,
        audit: &A,
        cancellation: &CancellationToken,
    ) -> Result<ExhaustedCleanupStatus, ManagerError> {
        let _guard = self.begin_reconciliation()?;
        let now = self.clock.now_unix_ms()?;
        let Some(work) = self.exhausted_work(request)? else {
            return Ok(ExhaustedCleanupStatus::AlreadyClear);
        };
        Self::emit(audit, &work, CleanupOutcome::Started, now)?;
        let Ok(observation) = driver.observe(&work.target, cancellation).await else {
            Self::emit(audit, &work, CleanupOutcome::Failed, now)?;
            return Err(ManagerError::reconciliation());
        };
        let Some(observation) = observation else {
            Self::emit(audit, &work, CleanupOutcome::AlreadyAbsent, now)?;
            self.finish_cleanup(&work, now)?;
            return Ok(ExhaustedCleanupStatus::AlreadyAbsent);
        };
        if request.resource_uid() != Some(observation.resource_uid()) {
            Self::emit(audit, &work, CleanupOutcome::Refused, now)?;
            return Err(ManagerError::resource_unconfirmed());
        }
        if driver
            .reap(&work.target, &observation, cancellation)
            .await
            .is_err()
        {
            Self::emit(audit, &work, CleanupOutcome::Failed, now)?;
            return Err(ManagerError::reconciliation());
        }
        Self::emit(audit, &work, CleanupOutcome::Reaped, now)?;
        self.finish_cleanup(&work, now)?;
        Ok(ExhaustedCleanupStatus::Reaped)
    }

    /// The cleanup an operator may finish for `request`: `None` when the
    /// named lease has no record awaiting cleanup.
    fn exhausted_work(
        &self,
        request: &ExhaustedCleanup,
    ) -> Result<Option<CleanupWork>, ManagerError> {
        let state = self.lock_state()?;
        let key = workspace_record_key(request.tenant(), request.workspace(), request.sandbox_id());
        let Some(record) = state
            .records
            .get(&key)
            .filter(|record| record.lease_id == request.lease_id())
        else {
            return Ok(None);
        };
        // An active lease, even one past its expiry that no pass has ended
        // yet, is live. A cleanup with retries left is the reconciler's.
        if record.lease_state == LeaseState::Active
            || (cleanup_needed(record) && record.cleanup.attempts < MAX_RECONCILE_ATTEMPTS)
        {
            return Err(ManagerError::not_exhausted());
        }
        if !cleanup_needed(record) {
            return Ok(None);
        }
        let mut work = cleanup_work(record)?;
        work.reason = CleanupReason::OperatorRequested;
        Ok(Some(work))
    }

    fn begin_reconciliation(&self) -> Result<ReconciliationGuard<'_>, ManagerError> {
        self.reconciling
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_current| ManagerError::reconciliation())?;
        Ok(ReconciliationGuard {
            active: &self.reconciling,
        })
    }

    fn prepare_cleanup(&self, now: u64) -> Result<PreparedCleanup, ManagerError> {
        let mut state = self.lock_state()?;
        let mut next = state.clone();
        let mut changed = false;
        let mut exhausted = false;
        let mut work = None;
        for record in next.records.values_mut() {
            expire_record(record, now, &mut changed);
            if !cleanup_needed(record) {
                continue;
            }
            if record.cleanup.attempts >= MAX_RECONCILE_ATTEMPTS {
                exhausted = true;
                continue;
            }
            record.cleanup.attempts += 1;
            changed = true;
            work = Some(cleanup_work(record)?);
            break;
        }
        if changed {
            self.commit(&mut state, next)?;
        }
        Ok(match work {
            Some(work) => PreparedCleanup::Work(work),
            None if exhausted => PreparedCleanup::Exhausted,
            None => PreparedCleanup::NoWork,
        })
    }

    fn emit<A: LifecycleAuditSink>(
        audit: &A,
        work: &CleanupWork,
        outcome: CleanupOutcome,
        now: u64,
    ) -> Result<(), ManagerError> {
        audit
            .record(&LifecycleAuditEvent::new(
                work.target.sandbox_id().to_owned(),
                work.target.lease_id().to_owned(),
                work.reason,
                outcome,
                work.attempt,
                now,
            ))
            .map_err(|_error| ManagerError::audit())
    }

    fn cleanup_failed<A: LifecycleAuditSink>(
        &self,
        audit: &A,
        work: &CleanupWork,
        now: u64,
    ) -> Result<ReconcileReport, ManagerError> {
        Self::emit(audit, work, CleanupOutcome::Failed, now)?;
        self.mark_failed(work)?;
        Err(ManagerError::reconciliation())
    }

    fn mark_failed(&self, work: &CleanupWork) -> Result<(), ManagerError> {
        self.update_cleanup(work, false, true, None)
    }

    fn finish_cleanup(&self, work: &CleanupWork, now: u64) -> Result<(), ManagerError> {
        self.update_cleanup(work, true, false, Some(now))
    }

    fn update_cleanup(
        &self,
        work: &CleanupWork,
        complete: bool,
        last_failed: bool,
        completed_at: Option<u64>,
    ) -> Result<(), ManagerError> {
        let mut state = self.lock_state()?;
        let mut next = state.clone();
        let key = workspace_record_key(
            work.target.tenant(),
            work.target.workspace(),
            work.target.sandbox_id(),
        );
        let record = next
            .records
            .get_mut(&key)
            .filter(|record| record.lease_id == work.target.lease_id())
            .ok_or_else(ManagerError::reconciliation)?;
        record.cleanup.complete = complete;
        record.cleanup.last_failed = last_failed;
        if let Some(recorded_at_unix_ms) = completed_at {
            record.sandbox_state = SandboxState::Stopped;
            if record.pause_state == PauseState::Pausing {
                record.pause_state = PauseState::Paused;
            }
            record.audit = StoredAudit {
                event: AuditEvent::Reaped,
                recorded_at_unix_ms,
            };
        }
        self.commit(&mut state, next)
    }
}

fn expire_record(record: &mut crate::state::Record, now: u64, changed: &mut bool) {
    if record.lease_state == LeaseState::Active && record.expires_at_unix_ms <= now {
        record.lease_state = LeaseState::Expired;
        record.audit = StoredAudit {
            event: AuditEvent::Expired,
            recorded_at_unix_ms: now,
        };
        *changed = true;
    }
}

fn cleanup_needed(record: &crate::state::Record) -> bool {
    matches!(
        record.lease_state,
        LeaseState::Released | LeaseState::Expired
    ) && (record.pause_state == PauseState::Pausing
        || record.sandbox_state != SandboxState::Stopped)
        && !record.cleanup.complete
}

fn cleanup_work(record: &crate::state::Record) -> Result<CleanupWork, ManagerError> {
    let target = ReconcileTarget::new(
        ProtocolVersion::current(),
        record.owner.tenant(),
        record.owner.workspace(),
        record.owner.run(),
        &record.lease_id,
        &record.sandbox_id,
    )
    .map_err(|_error| ManagerError::persistence())?;
    let reason = match (record.lease_state, record.pause_state) {
        (LeaseState::Released, PauseState::Pausing) => CleanupReason::PauseRequested,
        (LeaseState::Released, _) => CleanupReason::LeaseReleased,
        (LeaseState::Expired | LeaseState::Active, _) => CleanupReason::LeaseExpired,
    };
    Ok(CleanupWork {
        target,
        reason,
        attempt: record.cleanup.attempts,
    })
}

fn report(status: ReconcileStatus, attempt: u8) -> ReconcileReport {
    ReconcileReport { status, attempt }
}

struct ReconciliationGuard<'a> {
    active: &'a std::sync::atomic::AtomicBool,
}

impl Drop for ReconciliationGuard<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}
