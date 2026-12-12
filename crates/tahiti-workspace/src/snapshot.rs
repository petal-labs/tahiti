use std::fmt;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_manager::Clock;
use zeroize::{Zeroize as _, Zeroizing};

use crate::model::{WorkspaceScope, validate_compute_id};
use crate::{
    VolumeAuditDecision, VolumeAuditEvent, VolumeAuditSink, VolumeBackendError,
    VolumeBackendErrorCode, VolumeErrorCode, VolumeRetrySafety, WorkspaceKeyProvider,
    WorkspaceVolumeAttachment, WorkspaceVolumeBackend, WorkspaceVolumeError, WorkspaceVolumeRecord,
    WorkspaceVolumeTarget,
};

const SCHEMA_VERSION: u16 = 1;
const SNAPSHOT_MECHANISM: &str = "disk";
const MAX_MANIFEST_BYTES: usize = 4_096;
const MAX_POLICY_VERSION_BYTES: usize = 128;
const SHA256_PREFIX: &str = "sha256:";

type HmacSha256 = Hmac<Sha256>;

/// A control-plane-only key used to authenticate secret-free manifests.
pub struct SnapshotIntegrityKey {
    version: u32,
    bytes: Zeroizing<[u8; 32]>,
}

impl SnapshotIntegrityKey {
    /// Creates a control-plane manifest integrity key.
    ///
    /// # Errors
    ///
    /// Rejects the all-zero placeholder so an unset key cannot silently sign manifests.
    pub fn new(version: u32, mut bytes: [u8; 32]) -> Result<Self, WorkspaceVolumeError> {
        if version == 0 || bytes.iter().all(|byte| *byte == 0) {
            bytes.zeroize();
            return Err(WorkspaceVolumeError::invalid_request());
        }
        let key = Zeroizing::new(bytes);
        bytes.zeroize();
        Ok(Self {
            version,
            bytes: key,
        })
    }
}

impl fmt::Debug for SnapshotIntegrityKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotIntegrityKey { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct SnapshotManifestRequest {
    image_digest: String,
    policy_version: String,
}

impl SnapshotManifestRequest {
    /// Creates the trusted compatibility requirements for snapshot or restore.
    ///
    /// # Errors
    ///
    /// Rejects mutable image references and malformed or oversized policy versions.
    pub fn new(
        image_digest: impl Into<String>,
        policy_version: impl Into<String>,
    ) -> Result<Self, WorkspaceVolumeError> {
        let request = Self {
            image_digest: image_digest.into(),
            policy_version: policy_version.into(),
        };
        if !valid_image_digest(&request.image_digest)
            || !valid_policy_version(&request.policy_version)
        {
            return Err(WorkspaceVolumeError::invalid_request());
        }
        Ok(request)
    }
}

impl fmt::Debug for SnapshotManifestRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotManifestRequest { redacted: true }")
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredManifest {
    schema_version: u16,
    mechanism: String,
    image_digest: String,
    workspace_reference: String,
    policy_version: String,
    content_checksum: String,
    created_at_unix_ms: u64,
    integrity_key_version: u32,
    integrity_checksum: String,
}

#[derive(Serialize)]
struct UnsignedManifest<'a> {
    schema_version: u16,
    mechanism: &'a str,
    image_digest: &'a str,
    workspace_reference: &'a str,
    policy_version: &'a str,
    content_checksum: &'a str,
    created_at_unix_ms: u64,
    integrity_key_version: u32,
}

#[derive(Clone, Eq, PartialEq)]
pub struct SnapshotManifest(StoredManifest);

impl SnapshotManifest {
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.0.schema_version
    }

    #[must_use]
    pub fn mechanism(&self) -> &str {
        &self.0.mechanism
    }

    #[must_use]
    pub fn image_digest(&self) -> &str {
        &self.0.image_digest
    }

    #[must_use]
    pub fn workspace_reference(&self) -> &str {
        &self.0.workspace_reference
    }

    #[must_use]
    pub fn policy_version(&self) -> &str {
        &self.0.policy_version
    }

    #[must_use]
    pub fn content_checksum(&self) -> &str {
        &self.0.content_checksum
    }

    #[must_use]
    pub const fn created_at_unix_ms(&self) -> u64 {
        self.0.created_at_unix_ms
    }

    #[must_use]
    pub const fn integrity_key_version(&self) -> u32 {
        self.0.integrity_key_version
    }

    #[must_use]
    pub fn integrity_checksum(&self) -> &str {
        &self.0.integrity_checksum
    }

    /// Serializes the validated, authenticated manifest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if serialization unexpectedly fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, WorkspaceVolumeError> {
        serde_json::to_vec(&self.0).map_err(|_error| invalid_manifest())
    }

    fn create(
        request: &SnapshotManifestRequest,
        target: &WorkspaceVolumeTarget,
        content_checksum: String,
        created_at_unix_ms: u64,
        key: &SnapshotIntegrityKey,
    ) -> Result<Self, WorkspaceVolumeError> {
        let unsigned = UnsignedManifest {
            schema_version: SCHEMA_VERSION,
            mechanism: SNAPSHOT_MECHANISM,
            image_digest: &request.image_digest,
            workspace_reference: target.volume_id(),
            policy_version: &request.policy_version,
            content_checksum: &content_checksum,
            created_at_unix_ms,
            integrity_key_version: key.version,
        };
        let integrity_checksum = sign(&unsigned, key)?;
        Ok(Self(StoredManifest {
            schema_version: unsigned.schema_version,
            mechanism: unsigned.mechanism.to_owned(),
            image_digest: unsigned.image_digest.to_owned(),
            workspace_reference: unsigned.workspace_reference.to_owned(),
            policy_version: unsigned.policy_version.to_owned(),
            content_checksum,
            created_at_unix_ms,
            integrity_key_version: key.version,
            integrity_checksum,
        }))
    }

    fn from_bytes(bytes: &[u8], key: &SnapshotIntegrityKey) -> Result<Self, WorkspaceVolumeError> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(invalid_manifest());
        }
        let stored: StoredManifest =
            serde_json::from_slice(bytes).map_err(|_error| invalid_manifest())?;
        validate_stored(&stored)?;
        verify_signature(&stored, key)?;
        Ok(Self(stored))
    }
}

impl fmt::Debug for SnapshotManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotManifest { redacted: true }")
    }
}

pub struct SnapshotManifestManager<B, P, K> {
    backend: B,
    keys: P,
    clock: K,
    audit: Arc<dyn VolumeAuditSink>,
    integrity_key: SnapshotIntegrityKey,
}

impl<B, P, K> SnapshotManifestManager<B, P, K>
where
    B: WorkspaceVolumeBackend,
    P: WorkspaceKeyProvider,
    K: Clock,
{
    #[must_use]
    pub fn new(
        backend: B,
        keys: P,
        clock: K,
        audit: Arc<dyn VolumeAuditSink>,
        integrity_key: SnapshotIntegrityKey,
    ) -> Self {
        Self {
            backend,
            keys,
            clock,
            audit,
            integrity_key,
        }
    }

    /// Creates an authenticated manifest from detached disk state only.
    ///
    /// # Errors
    ///
    /// Fails closed on live writers, authorization, integrity, audit, or backend uncertainty.
    pub fn create(
        &self,
        authorization: &AuthorizationContext,
        target: &WorkspaceVolumeTarget,
        request: &SnapshotManifestRequest,
        cancellation: &CancellationToken,
    ) -> Result<SnapshotManifest, WorkspaceVolumeError> {
        let (scope, now) = self.authorized_scope(authorization, cancellation)?;
        let expected = WorkspaceVolumeTarget::new(&scope);
        if target != &expected {
            self.record(VolumeAuditDecision::Denied, &scope, target, None, now)?;
            return Err(not_found());
        }
        self.verify_volume(&scope, target, None, now)?;
        let checksum = self.checksum(&scope, target, None, now)?;
        require_not_cancelled(cancellation)?;
        let manifest =
            SnapshotManifest::create(request, target, checksum, now, &self.integrity_key)?;
        self.record(
            VolumeAuditDecision::SnapshotCreated,
            &scope,
            target,
            None,
            now,
        )?;
        Ok(manifest)
    }

    /// Restores a detached disk only after all manifest and disk checks pass.
    ///
    /// # Errors
    ///
    /// Fails closed on stale policy/image, cross-workspace, tamper, audit, or backend uncertainty.
    pub fn restore(
        &self,
        authorization: &AuthorizationContext,
        manifest_bytes: &[u8],
        expected: &SnapshotManifestRequest,
        compute_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceVolumeAttachment, WorkspaceVolumeError> {
        validate_compute_id(compute_id)?;
        let (scope, now) = self.authorized_scope(authorization, cancellation)?;
        let target = WorkspaceVolumeTarget::new(&scope);
        let manifest = match SnapshotManifest::from_bytes(manifest_bytes, &self.integrity_key) {
            Ok(manifest) => manifest,
            Err(error) => {
                self.record(
                    VolumeAuditDecision::Denied,
                    &scope,
                    &target,
                    Some(compute_id),
                    now,
                )?;
                return Err(error);
            }
        };
        self.verify_compatibility(&manifest, expected, &scope, &target, compute_id, now)?;
        self.verify_volume(&scope, &target, Some(compute_id), now)?;
        let checksum = self.checksum(&scope, &target, Some(compute_id), now)?;
        if checksum != manifest.content_checksum() {
            self.record(
                VolumeAuditDecision::Denied,
                &scope,
                &target,
                Some(compute_id),
                now,
            )?;
            return Err(integrity_error());
        }
        self.authorize_restore(&scope, &target, compute_id, now, cancellation)?;
        self.backend
            .attach_snapshot(target.volume_id(), compute_id, manifest.content_checksum())
            .map_err(map_restore_backend)?;
        Ok(WorkspaceVolumeAttachment {
            target,
            compute_id: compute_id.to_owned(),
        })
    }

    fn verify_compatibility(
        &self,
        manifest: &SnapshotManifest,
        expected: &SnapshotManifestRequest,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: &str,
        now: u64,
    ) -> Result<(), WorkspaceVolumeError> {
        let cross_workspace = manifest.workspace_reference() != target.volume_id();
        let stale = manifest.image_digest() != expected.image_digest
            || manifest.policy_version() != expected.policy_version;
        if cross_workspace || stale {
            self.record(
                VolumeAuditDecision::Denied,
                scope,
                target,
                Some(compute_id),
                now,
            )?;
            return Err(if cross_workspace {
                not_found()
            } else {
                integrity_error()
            });
        }
        Ok(())
    }

    fn authorize_restore(
        &self,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: &str,
        now: u64,
        cancellation: &CancellationToken,
    ) -> Result<(), WorkspaceVolumeError> {
        self.record(
            VolumeAuditDecision::RestoreAuthorized,
            scope,
            target,
            Some(compute_id),
            now,
        )?;
        require_not_cancelled(cancellation)
    }

    fn verify_volume(
        &self,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<(), WorkspaceVolumeError> {
        let key = match self.keys.resolve(scope.tenant(), scope.workspace()) {
            Ok(key) => key,
            Err(_error) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                return Err(key_unavailable());
            }
        };
        let record = match self.backend.inspect(target.volume_id()) {
            Ok(record) => record,
            Err(error) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                return Err(map_preflight_backend(error));
            }
        };
        if !valid_record(&record, target, scope, &key) {
            self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
            return Err(integrity_error());
        }
        Ok(())
    }

    fn checksum(
        &self,
        scope: &WorkspaceScope,
        target: &WorkspaceVolumeTarget,
        compute_id: Option<&str>,
        now: u64,
    ) -> Result<String, WorkspaceVolumeError> {
        match self.backend.snapshot_checksum(target.volume_id()) {
            Ok(checksum) if valid_checksum(&checksum) => Ok(checksum),
            Ok(_checksum) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                Err(integrity_error())
            }
            Err(error) => {
                self.record(VolumeAuditDecision::Denied, scope, target, compute_id, now)?;
                Err(map_snapshot_backend(error))
            }
        }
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

impl<B, P, K> fmt::Debug for SnapshotManifestManager<B, P, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotManifestManager { redacted: true }")
    }
}

fn sign(
    manifest: &UnsignedManifest<'_>,
    key: &SnapshotIntegrityKey,
) -> Result<String, WorkspaceVolumeError> {
    let bytes = serde_json::to_vec(manifest).map_err(|_error| invalid_manifest())?;
    let mut mac =
        HmacSha256::new_from_slice(key.bytes.as_slice()).map_err(|_error| integrity_error())?;
    mac.update(&bytes);
    Ok(format!("{:x}", mac.finalize().into_bytes()))
}

fn verify_signature(
    stored: &StoredManifest,
    key: &SnapshotIntegrityKey,
) -> Result<(), WorkspaceVolumeError> {
    let unsigned = unsigned(stored);
    if stored.integrity_key_version != key.version {
        return Err(integrity_error());
    }
    let bytes = serde_json::to_vec(&unsigned).map_err(|_error| invalid_manifest())?;
    let signature = decode_checksum(&stored.integrity_checksum).ok_or_else(integrity_error)?;
    let mut mac =
        HmacSha256::new_from_slice(key.bytes.as_slice()).map_err(|_error| integrity_error())?;
    mac.update(&bytes);
    mac.verify_slice(&signature)
        .map_err(|_error| integrity_error())
}

fn unsigned(stored: &StoredManifest) -> UnsignedManifest<'_> {
    UnsignedManifest {
        schema_version: stored.schema_version,
        mechanism: &stored.mechanism,
        image_digest: &stored.image_digest,
        workspace_reference: &stored.workspace_reference,
        policy_version: &stored.policy_version,
        content_checksum: &stored.content_checksum,
        created_at_unix_ms: stored.created_at_unix_ms,
        integrity_key_version: stored.integrity_key_version,
    }
}

fn validate_stored(stored: &StoredManifest) -> Result<(), WorkspaceVolumeError> {
    if stored.schema_version != SCHEMA_VERSION
        || stored.mechanism != SNAPSHOT_MECHANISM
        || !valid_image_digest(&stored.image_digest)
        || !valid_volume_reference(&stored.workspace_reference)
        || !valid_policy_version(&stored.policy_version)
        || !valid_checksum(&stored.content_checksum)
        || stored.integrity_key_version == 0
        || !valid_checksum(&stored.integrity_checksum)
    {
        return Err(invalid_manifest());
    }
    Ok(())
}

fn valid_record(
    record: &WorkspaceVolumeRecord,
    target: &WorkspaceVolumeTarget,
    scope: &WorkspaceScope,
    key: &crate::KeyReference,
) -> bool {
    record.volume_id() == target.volume_id()
        && record.owner_binding() == scope.owner_binding()
        && record.key_reference() == key
        && record.encrypted_at_rest()
        && !record.abandoned()
}

fn valid_image_digest(value: &str) -> bool {
    value
        .strip_prefix(SHA256_PREFIX)
        .is_some_and(valid_checksum)
}

fn valid_volume_reference(value: &str) -> bool {
    value
        .strip_prefix("vol_")
        .is_some_and(|digest| digest.len() == 32 && digest.bytes().all(is_lower_hex))
}

fn valid_policy_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_POLICY_VERSION_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_checksum(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(is_lower_hex)
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn decode_checksum(value: &str) -> Option<[u8; 32]> {
    if !valid_checksum(value) {
        return None;
    }
    let mut bytes = [0_u8; 32];
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (index, pair) in pairs.iter().enumerate() {
        bytes[index] = (decode_nibble(pair[0])? << 4) | decode_nibble(pair[1])?;
    }
    Some(bytes)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn require_not_cancelled(token: &CancellationToken) -> Result<(), WorkspaceVolumeError> {
    if token.is_cancelled() {
        return Err(WorkspaceVolumeError::new(
            VolumeErrorCode::Cancelled,
            VolumeRetrySafety::Safe,
            "workspace snapshot operation was cancelled",
        ));
    }
    Ok(())
}

fn map_preflight_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Safe),
    }
}

fn map_snapshot_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Safe),
    }
}

fn map_restore_backend(error: VolumeBackendError) -> WorkspaceVolumeError {
    match error.code() {
        VolumeBackendErrorCode::NotFound => not_found(),
        VolumeBackendErrorCode::Conflict => conflict(),
        VolumeBackendErrorCode::Unavailable => backend_unavailable(VolumeRetrySafety::Unsafe),
    }
}

fn invalid_manifest() -> WorkspaceVolumeError {
    WorkspaceVolumeError::invalid_request()
}

fn not_found() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::NotFound,
        VolumeRetrySafety::Never,
        "workspace snapshot was not found",
    )
}

fn conflict() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::Conflict,
        VolumeRetrySafety::Safe,
        "workspace snapshot conflicts with current state",
    )
}

fn integrity_error() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::Integrity,
        VolumeRetrySafety::Never,
        "workspace snapshot integrity verification failed",
    )
}

fn identity_expired() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::IdentityExpired,
        VolumeRetrySafety::Never,
        "workspace snapshot identity is expired",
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
        "workspace snapshot audit is unavailable",
    )
}

fn clock_unavailable() -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::ClockUnavailable,
        VolumeRetrySafety::Safe,
        "trusted workspace snapshot time is unavailable",
    )
}

fn backend_unavailable(retry_safety: VolumeRetrySafety) -> WorkspaceVolumeError {
    WorkspaceVolumeError::new(
        VolumeErrorCode::BackendUnavailable,
        retry_safety,
        "workspace snapshot backend is unavailable",
    )
}
