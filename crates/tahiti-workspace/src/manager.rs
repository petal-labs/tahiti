use std::{fmt, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_manager::Clock;

use crate::{
    VolumeAuditDecision, VolumeAuditEvent, VolumeAuditSink, VolumeBackendError,
    VolumeBackendErrorCode, VolumeErrorCode, VolumeRetrySafety, WorkspaceKeyProvider,
    WorkspaceVolumeAttachment, WorkspaceVolumeBackend, WorkspaceVolumeError, WorkspaceVolumeRecord,
    WorkspaceVolumeTarget,
    model::{WorkspaceScope, validate_compute_id},
};

pub struct WorkspaceVolumeManager<B, P, K> {
    backend: B,
    keys: P,
    clock: K,
    audit: Arc<dyn VolumeAuditSink>,
}

impl<B, P, K> WorkspaceVolumeManager<B, P, K>
where
    B: WorkspaceVolumeBackend,
    P: WorkspaceKeyProvider,
    K: Clock,
{
    #[must_use]
    pub fn new(backend: B, keys: P, clock: K, audit: Arc<dyn VolumeAuditSink>) -> Self {
        Self {
            backend,
            keys,
            clock,
            audit,
        }
    }

    /// Claims exactly one encrypted volume for the authenticated workspace.
    ///
    /// # Errors
    ///
    /// Fails closed on identity, clock, key, audit, backend, or integrity uncertainty.
    pub fn claim(
        &self,
        authorization: &AuthorizationContext,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceVolumeTarget, WorkspaceVolumeError> {
        let (scope, now) = self.authorized_scope(authorization, cancellation)?;
        let target = WorkspaceVolumeTarget::new(&scope);
        let key = self.resolve_key(&scope, &target, None, now)?;
        let desired =
            WorkspaceVolumeRecord::new(target.volume_id(), &scope.owner_binding(), key.clone());
        self.record(
            VolumeAuditDecision::ClaimAuthorized,
            &scope,
            &target,
            None,
            now,
        )?;
        require_not_cancelled(cancellation)?;
        let record = self.backend.ensure(&desired).map_err(map_claim_backend)?;
        self.verify_or_record(&record, &target, &scope, &key, None, now)?;
        Ok(target)
    }

    /// Attaches only the authenticated workspace's encrypted volume.
    ///
    /// # Errors
    ///
    /// Cross-workspace, abandoned, relabelled, tampered, and concurrent attaches fail closed.
    pub fn attach(
        &self,
        authorization: &AuthorizationContext,
        target: &WorkspaceVolumeTarget,
        compute_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceVolumeAttachment, WorkspaceVolumeError> {
        validate_compute_id(compute_id)?;
        let (scope, now) = self.authorized_scope(authorization, cancellation)?;
        let expected = WorkspaceVolumeTarget::new(&scope);
        if target != &expected {
            self.record(
                VolumeAuditDecision::Denied,
                &scope,
                target,
                Some(compute_id),
                now,
            )?;
            return Err(not_found());
        }
        let key = self.resolve_key(&scope, target, Some(compute_id), now)?;
        let record = self.inspect(target, &scope, Some(compute_id), now)?;
        self.verify_or_record(&record, target, &scope, &key, Some(compute_id), now)?;
        self.record(
            VolumeAuditDecision::AttachAuthorized,
            &scope,
            target,
            Some(compute_id),
            now,
        )?;
        require_not_cancelled(cancellation)?;
        self.backend
            .attach(target.volume_id(), compute_id)
            .map_err(map_attach_backend)?;
        Ok(WorkspaceVolumeAttachment {
            target: target.clone(),
            compute_id: compute_id.to_owned(),
        })
    }

    /// Detaches a matching compute while preserving encrypted workspace data.
    ///
    /// # Errors
    ///
    /// Ownership, integrity, audit, and backend uncertainty fail closed.
    pub fn detach(
        &self,
        authorization: &AuthorizationContext,
        attachment: &WorkspaceVolumeAttachment,
        cancellation: &CancellationToken,
    ) -> Result<(), WorkspaceVolumeError> {
        let (scope, now) = self.authorized_scope(authorization, cancellation)?;
        let expected = WorkspaceVolumeTarget::new(&scope);
        if attachment.target() != &expected {
            self.record(
                VolumeAuditDecision::Denied,
                &scope,
                attachment.target(),
                Some(attachment.compute_id()),
                now,
            )?;
            return Err(not_found());
        }
        let key = self.resolve_key(
            &scope,
            attachment.target(),
            Some(attachment.compute_id()),
            now,
        )?;
        let record = self.inspect(
            attachment.target(),
            &scope,
            Some(attachment.compute_id()),
            now,
        )?;
        self.verify_or_record(
            &record,
            attachment.target(),
            &scope,
            &key,
            Some(attachment.compute_id()),
            now,
        )?;
        self.record(
            VolumeAuditDecision::DetachAuthorized,
            &scope,
            attachment.target(),
            Some(attachment.compute_id()),
            now,
        )?;
        require_not_cancelled(cancellation)?;
        self.backend
            .detach(attachment.target().volume_id(), attachment.compute_id())
            .map_err(map_detach_backend)
    }

    /// Releases `compute_id`'s hold on the tenant and workspace's volume,
    /// for the control plane once that compute is gone, such as after
    /// reconciliation reaps its sandbox (ADR-057).
    ///
    /// No caller credential is needed: the control plane is the only
    /// caller, and releasing never reads or exposes the volume. The release
    /// is audited before the detach. A volume that does not exist, has no
    /// holder, or is held by another compute is left unchanged, so a
    /// retried release is a no-op.
    ///
    /// # Errors
    ///
    /// Invalid identifiers, cancellation, and clock, audit, or backend
    /// uncertainty fail closed with the compute still holding the volume.
    pub fn release(
        &self,
        tenant: &str,
        workspace: &str,
        compute_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<(), WorkspaceVolumeError> {
        validate_compute_id(compute_id)?;
        let scope = WorkspaceScope::from_parts(tenant, workspace)
            .map_err(|()| WorkspaceVolumeError::invalid_request())?;
        let target = WorkspaceVolumeTarget::new(&scope);
        require_not_cancelled(cancellation)?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| clock_unavailable())?;
        let holder = match self.backend.holder(target.volume_id()) {
            Ok(holder) => holder,
            Err(error) if error.code() == VolumeBackendErrorCode::NotFound => return Ok(()),
            Err(error) => return Err(map_detach_backend(error)),
        };
        if holder.as_deref() != Some(compute_id) {
            return Ok(());
        }
        self.record(
            VolumeAuditDecision::DetachAuthorized,
            &scope,
            &target,
            Some(compute_id),
            now,
        )?;
        require_not_cancelled(cancellation)?;
        self.backend
            .detach(target.volume_id(), compute_id)
            .map_err(map_detach_backend)
    }

    fn authorized_scope(
        &self,
        authorization: &AuthorizationContext,
        cancellation: &CancellationToken,
    ) -> Result<(WorkspaceScope, u64), WorkspaceVolumeError> {
        require_not_cancelled(cancellation)?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| clock_unavailable())?;
        match authorization.credential_expires_at_unix_ms() {
            Some(expires) if expires > now => {
                Ok((WorkspaceScope::from_authorization(authorization), now))
            }
            _ => Err(identity_expired()),
        }
    }

    fn resolve_key(
        &self,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<crate::KeyReference, WorkspaceVolumeError> {
        match self.keys.resolve(scope.tenant(), scope.workspace()) {
            Ok(key) => Ok(key),
            Err(_error) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                Err(key_unavailable())
            }
        }
    }

    fn inspect(
        &self,
        target: &WorkspaceVolumeTarget,
        scope: &WorkspaceScope,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<WorkspaceVolumeRecord, WorkspaceVolumeError> {
        match self.backend.inspect(target.volume_id()) {
            Ok(record) => Ok(record),
            Err(error) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                Err(map_preflight_backend(error))
            }
        }
    }

    fn verify_or_record(
        &self,
        record: &WorkspaceVolumeRecord,
        target: &WorkspaceVolumeTarget,
        scope: &WorkspaceScope,
        key: &crate::KeyReference,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<(), WorkspaceVolumeError> {
        if let Err(error) = verify_record(record, target, scope, key) {
            self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
            return Err(error);
        }
        Ok(())
    }

    fn record(
        &self,
        decision: VolumeAuditDecision,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<(), WorkspaceVolumeError> {
        self.audit
            .record(&VolumeAuditEvent::new(
                decision,
                scope.tenant(),
                scope.workspace(),
                target.volume_id(),
                compute_id,
                now,
            ))
            .map_err(|_error| audit_unavailable())
    }
}

fn verify_record(
    record: &WorkspaceVolumeRecord,
    target: &WorkspaceVolumeTarget,
    scope: &WorkspaceScope,
    key: &crate::KeyReference,
) -> Result<(), WorkspaceVolumeError> {
    if record.volume_id() != target.volume_id()
        || record.owner_binding() != scope.owner_binding()
        || record.key_reference() != key
        || !record.encrypted_at_rest()
        || record.abandoned()
    {
        return Err(integrity_error());
    }
    Ok(())
}

fn require_not_cancelled(token: &CancellationToken) -> Result<(), WorkspaceVolumeError> {
    if token.is_cancelled() {
        return Err(WorkspaceVolumeError::new(
            VolumeErrorCode::Cancelled,
            VolumeRetrySafety::Safe,
            "workspace volume operation was cancelled",
        ));
    }
    Ok(())
}

fn map_claim_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::NotFound | VolumeBackendErrorCode::Unavailable => {
            backend_unavailable(VolumeRetrySafety::Safe)
        }
    }
}

fn map_preflight_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Safe),
    }
}

fn map_attach_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Unsafe),
    }
}

fn map_detach_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Safe),
    }
}

fn not_found() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::NotFound,
        VolumeRetrySafety::Never,
        "workspace volume was not found",
    )
}

fn conflict() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::Conflict,
        VolumeRetrySafety::Never,
        "workspace volume operation conflicts with current state",
    )
}

fn integrity_error() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::Integrity,
        VolumeRetrySafety::Never,
        "workspace volume integrity verification failed",
    )
}

fn identity_expired() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::IdentityExpired,
        VolumeRetrySafety::Never,
        "workspace volume identity is expired",
    )
}

fn key_unavailable() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::KeyUnavailable,
        VolumeRetrySafety::Safe,
        "workspace key reference is unavailable",
    )
}

fn audit_unavailable() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::AuditUnavailable,
        VolumeRetrySafety::Safe,
        "workspace volume audit is unavailable",
    )
}

fn clock_unavailable() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::ClockUnavailable,
        VolumeRetrySafety::Safe,
        "trusted workspace volume time is unavailable",
    )
}

fn backend_unavailable(retry_safety: VolumeRetrySafety) -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::BackendUnavailable,
        retry_safety,
        "workspace volume backend is unavailable",
    )
}

impl<B, P, K> fmt::Debug for WorkspaceVolumeManager<B, P, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceVolumeManager { redacted: true }")
    }
}
