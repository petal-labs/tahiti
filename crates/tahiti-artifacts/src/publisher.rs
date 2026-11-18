use std::{fmt, path::Path, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_manager::Clock;

use crate::{
    ArtifactAuditDecision, ArtifactAuditEvent, ArtifactAuditSink, ArtifactError, ArtifactErrorCode,
    ArtifactPublication, ArtifactPublishRequest, ArtifactQuarantine, ArtifactQuarantineError,
    ArtifactRetrySafety, ArtifactScanner, ArtifactScope, ArtifactStore, ArtifactStoreError,
    PublishedArtifact,
    model::{artifact_id, valid_metadata},
    source::{SourceError, WorkspaceSource},
};

pub struct ArtifactPublisher<Q, S, A, K> {
    source: WorkspaceSource,
    scope: ArtifactScope,
    policy_version: String,
    quarantine: Q,
    scanner: S,
    artifacts: A,
    clock: K,
    audit: Arc<dyn ArtifactAuditSink>,
}

impl<Q, S, A, K> ArtifactPublisher<Q, S, A, K>
where
    Q: ArtifactQuarantine,
    S: ArtifactScanner,
    A: ArtifactStore,
    K: Clock,
{
    /// Opens one workspace-rooted artifact publication boundary.
    ///
    /// # Errors
    ///
    /// Rejects invalid configuration or a workspace root that cannot be opened safely.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        workspace_root: &Path,
        scope: ArtifactScope,
        policy_version: impl Into<String>,
        quarantine: Q,
        scanner: S,
        artifacts: A,
        clock: K,
        audit: Arc<dyn ArtifactAuditSink>,
    ) -> Result<Self, ArtifactError> {
        let policy_version = policy_version.into();
        if !valid_metadata(&policy_version) {
            return Err(ArtifactError::invalid_request());
        }
        let source = WorkspaceSource::open(workspace_root).map_err(map_source)?;
        Ok(Self {
            source,
            scope,
            policy_version,
            quarantine,
            scanner,
            artifacts,
            clock,
            audit,
        })
    }

    /// Copies, quarantines, scans, audits, and immutably publishes one file.
    ///
    /// # Errors
    ///
    /// Fails closed on identity, confinement, checksum, scan, audit, or storage uncertainty.
    pub fn publish(
        &self,
        authorization: &AuthorizationContext,
        request: &ArtifactPublishRequest,
        cancellation: &CancellationToken,
    ) -> Result<PublishedArtifact, ArtifactError> {
        let receipt_id = request.receipt_id(&self.scope);
        let now = self.authorize(authorization, request, &receipt_id, cancellation)?;
        let quarantined = self.stage(request, &receipt_id, now, cancellation)?;
        let computed_id = request.expected_sha256();
        let report = match self.scanner.scan(&quarantined, cancellation) {
            Ok(report) => report,
            Err(_error) if cancellation.is_cancelled() => return Err(cancelled()),
            Err(_error) => {
                self.record_denied(computed_id, &receipt_id, now)?;
                return Err(scanner_unavailable());
            }
        };
        if !report.is_clean() {
            self.record_denied(computed_id, &receipt_id, now)?;
            return Err(malware_detected());
        }
        require_not_cancelled(cancellation)?;
        let artifact = self.metadata(
            authorization,
            request,
            computed_id,
            quarantined.bytes().len(),
            &report,
            now,
        );
        self.record(
            ArtifactAuditDecision::PublishAuthorized,
            computed_id,
            &receipt_id,
            now,
        )?;
        require_not_cancelled(cancellation)?;
        self.artifacts
            .publish(&ArtifactPublication::new(
                receipt_id,
                artifact,
                &quarantined,
            ))
            .map_err(map_store)
    }

    fn stage(
        &self,
        request: &ArtifactPublishRequest,
        receipt_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<crate::QuarantinedArtifact, ArtifactError> {
        let bytes = match self.source.copy(request, cancellation) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.record_denied(request.expected_sha256(), receipt_id, now)?;
                return Err(map_source(error));
            }
        };
        if artifact_id(&bytes) != request.expected_sha256() {
            self.record_denied(request.expected_sha256(), receipt_id, now)?;
            return Err(checksum_mismatch());
        }
        match self
            .quarantine
            .stage(&request.quarantine_id(&self.scope), bytes)
        {
            Ok(quarantined) => Ok(quarantined),
            Err(error) => {
                self.record_denied(request.expected_sha256(), receipt_id, now)?;
                Err(map_quarantine(error))
            }
        }
    }

    fn authorize(
        &self,
        authorization: &AuthorizationContext,
        request: &ArtifactPublishRequest,
        receipt_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<u64, ArtifactError> {
        require_not_cancelled(cancellation)?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| clock_unavailable())?;
        if !self
            .scope
            .matches(authorization.tenant(), authorization.workspace())
        {
            self.record_denied(request.expected_sha256(), receipt_id, now)?;
            return Err(not_found());
        }
        match authorization.credential_expires_at_unix_ms() {
            Some(expires) if expires > now => Ok(now),
            _ => {
                self.record_denied(request.expected_sha256(), receipt_id, now)?;
                Err(identity_expired())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn metadata(
        &self,
        authorization: &AuthorizationContext,
        request: &ArtifactPublishRequest,
        artifact_id: &str,
        size: usize,
        report: &crate::ScanReport,
        now: u64,
    ) -> PublishedArtifact {
        PublishedArtifact::new(
            artifact_id.to_owned(),
            size as u64,
            self.scope.binding(),
            request.source_binding(&self.scope, authorization.run()),
            self.policy_version.clone(),
            report.scanner().to_owned(),
            report.version().to_owned(),
            now,
        )
    }

    fn record_denied(
        &self,
        artifact_id: &str,
        receipt_id: &str,
        now: u64,
    ) -> Result<(), ArtifactError> {
        self.record(ArtifactAuditDecision::Denied, artifact_id, receipt_id, now)
    }

    fn record(
        &self,
        decision: ArtifactAuditDecision,
        artifact_id: &str,
        receipt_id: &str,
        now: u64,
    ) -> Result<(), ArtifactError> {
        self.audit
            .record(&ArtifactAuditEvent::new(
                decision,
                self.scope.binding(),
                artifact_id,
                receipt_id,
                now,
            ))
            .map_err(|_error| audit_unavailable())
    }
}

impl<Q, S, A, K> fmt::Debug for ArtifactPublisher<Q, S, A, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactPublisher { redacted: true }")
    }
}

fn require_not_cancelled(cancellation: &CancellationToken) -> Result<(), ArtifactError> {
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    Ok(())
}

fn map_source(error: SourceError) -> ArtifactError {
    match error {
        SourceError::Configuration => ArtifactError::invalid_request(),
        SourceError::NotFound => not_found(),
        SourceError::Unsupported | SourceError::Rejected => unsupported_file(),
        SourceError::TooLarge => too_large(),
        SourceError::Cancelled => cancelled(),
    }
}

fn map_quarantine(error: ArtifactQuarantineError) -> ArtifactError {
    match error {
        ArtifactQuarantineError::Conflict => conflict(),
        ArtifactQuarantineError::Unavailable => quarantine_unavailable(),
    }
}

fn map_store(error: ArtifactStoreError) -> ArtifactError {
    match error {
        ArtifactStoreError::Conflict | ArtifactStoreError::Integrity => conflict(),
        ArtifactStoreError::NotFound | ArtifactStoreError::Unavailable => store_unavailable(),
    }
}

fn not_found() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::NotFound,
        ArtifactRetrySafety::Never,
        "artifact source was not found",
    )
}

fn unsupported_file() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::UnsupportedFile,
        ArtifactRetrySafety::Never,
        "artifact source is not a supported file",
    )
}

fn too_large() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::TooLarge,
        ArtifactRetrySafety::Never,
        "artifact source exceeds the size limit",
    )
}

fn checksum_mismatch() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::ChecksumMismatch,
        ArtifactRetrySafety::Never,
        "artifact source checksum does not match",
    )
}

fn malware_detected() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::MalwareDetected,
        ArtifactRetrySafety::Never,
        "artifact scan rejected the quarantined content",
    )
}

fn identity_expired() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::IdentityExpired,
        ArtifactRetrySafety::Never,
        "artifact publisher identity is expired",
    )
}

fn cancelled() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::Cancelled,
        ArtifactRetrySafety::Safe,
        "artifact publish operation was cancelled",
    )
}

fn scanner_unavailable() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::ScannerUnavailable,
        ArtifactRetrySafety::Safe,
        "artifact scanner is unavailable",
    )
}

fn quarantine_unavailable() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::QuarantineUnavailable,
        ArtifactRetrySafety::Safe,
        "artifact quarantine is unavailable",
    )
}

fn store_unavailable() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::StoreUnavailable,
        ArtifactRetrySafety::Safe,
        "artifact store is unavailable",
    )
}

fn audit_unavailable() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::AuditUnavailable,
        ArtifactRetrySafety::Safe,
        "artifact audit is unavailable",
    )
}

fn clock_unavailable() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::ClockUnavailable,
        ArtifactRetrySafety::Safe,
        "trusted artifact time is unavailable",
    )
}

fn conflict() -> ArtifactError {
    ArtifactError::new(
        ArtifactErrorCode::Conflict,
        ArtifactRetrySafety::Never,
        "artifact publication conflicts with existing state",
    )
}
