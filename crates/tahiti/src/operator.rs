//! Operator identities and the operator lifecycle commands (#145).
//!
//! An operator is a principal of its own, never a workload: its certificate
//! is verified under the same client CA, and a trusted binding names the
//! tenants it may manage. Workload bindings and operator bindings never
//! share a principal, so neither can act as the other.

use std::collections::{BTreeSet, HashMap};

use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tahiti_browser::{ProfileKeyDestruction, ProfileRemoval};
use tahiti_manager::ExhaustedCleanupStatus;
use tahiti_protocol::{ProtocolError, ProtocolVersion, Validate, validate_identifier};
use tahiti_workspace::KeyDestructionState;

use crate::{ServiceError, ServiceErrorKind, config::ConfigError, identity::principal};

/// The most operator identities one service binds.
pub const MAX_OPERATORS: usize = 64;
/// The most tenants one operator may manage.
pub const MAX_OPERATOR_TENANTS: usize = 1_024;

/// One trusted operator: its SPIFFE principal and the tenants it manages.
#[derive(Clone, Eq, PartialEq)]
pub struct OperatorBinding {
    principal: String,
    tenants: BTreeSet<String>,
}

impl OperatorBinding {
    /// # Errors
    ///
    /// Returns [`ConfigError`] for a principal that is not a SPIFFE ID, no
    /// tenants, too many, a duplicate, or a malformed tenant.
    pub fn new(principal: &str, tenants: &[&str]) -> Result<Self, ConfigError> {
        // A binding runs the principal check every workload binding passes
        // (ADR-003); its placeholder scope is discarded.
        tahiti_auth::IdentityBinding::new(principal, "operator", "operator", "operator")
            .map_err(|_error| ConfigError)?;
        if tenants.is_empty() || tenants.len() > MAX_OPERATOR_TENANTS {
            return Err(ConfigError);
        }
        let mut set = BTreeSet::new();
        for tenant in tenants {
            validate_identifier(tenant).map_err(|_error| ConfigError)?;
            if !set.insert((*tenant).to_owned()) {
                return Err(ConfigError);
            }
        }
        Ok(Self {
            principal: principal.to_owned(),
            tenants: set,
        })
    }

    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }
}

impl std::fmt::Debug for OperatorBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OperatorBinding { redacted: true }")
    }
}

/// The trusted operator bindings. Empty, no operator command is served.
#[derive(Default)]
pub struct OperatorPolicy {
    bindings: HashMap<String, BTreeSet<String>>,
}

impl std::fmt::Debug for OperatorPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OperatorPolicy { redacted: true }")
    }
}

impl OperatorPolicy {
    /// # Errors
    ///
    /// Returns [`ConfigError`] for too many bindings or a duplicate
    /// principal.
    pub fn new(bindings: Vec<OperatorBinding>) -> Result<Self, ConfigError> {
        if bindings.len() > MAX_OPERATORS {
            return Err(ConfigError);
        }
        let mut map = HashMap::with_capacity(bindings.len());
        for binding in bindings {
            if map.insert(binding.principal, binding.tenants).is_some() {
                return Err(ConfigError);
            }
        }
        Ok(Self { bindings: map })
    }

    pub(crate) fn principals(&self) -> impl Iterator<Item = &str> {
        self.bindings.keys().map(String::as_str)
    }

    /// The operator the verified certificate chain names.
    ///
    /// # Errors
    ///
    /// `MissingCredential` without a certificate, `InvalidIdentity` for a
    /// certificate without exactly one SPIFFE URI, `ExpiredIdentity` once
    /// it has expired, and `Forbidden` for any principal that is not a
    /// bound operator, workloads included.
    pub fn authorize(
        &self,
        chain: Option<&[CertificateDer<'_>]>,
        now_unix_ms: u64,
    ) -> Result<OperatorContext, ServiceError> {
        let leaf = chain
            .and_then(<[CertificateDer<'_>]>::first)
            .ok_or(ServiceError::new(ServiceErrorKind::MissingCredential))?;
        let (principal, not_after_unix_ms) = principal(leaf)?;
        if not_after_unix_ms <= now_unix_ms {
            return Err(ServiceError::new(ServiceErrorKind::ExpiredIdentity));
        }
        if !self.bindings.contains_key(&principal) {
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        Ok(OperatorContext { principal })
    }

    /// Whether `operator` may manage `tenant`'s resources.
    #[must_use]
    pub fn manages(&self, operator: &OperatorContext, tenant: &str) -> bool {
        self.bindings
            .get(&operator.principal)
            .is_some_and(|tenants| tenants.contains(tenant))
    }
}

/// A verified operator.
#[derive(Clone, Eq, PartialEq)]
pub struct OperatorContext {
    principal: String,
}

impl OperatorContext {
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }
}

impl std::fmt::Debug for OperatorContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OperatorContext { redacted: true }")
    }
}

/// `POST /v1/operator/sandboxes/clear-exhausted`: finishes the cleanup of
/// one sandbox whose retries are exhausted. `resource_uid` is the UID the
/// operator confirmed in the cluster; it is needed only while the resource
/// still runs.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExhaustedSandboxClear {
    pub version: ProtocolVersion,
    pub tenant: String,
    pub workspace: String,
    pub sandbox_id: String,
    pub lease_id: String,
    #[serde(default)]
    pub resource_uid: Option<String>,
}

impl Validate for ExhaustedSandboxClear {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        // The UID is checked by the driver's own rule when the request
        // becomes a manager request, before anything is authorized.
        for value in [
            &self.tenant,
            &self.workspace,
            &self.sandbox_id,
            &self.lease_id,
        ] {
            validate_identifier(value)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for ExhaustedSandboxClear {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ExhaustedSandboxClear { redacted: true }")
    }
}

/// What clearing did.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClearOutcome {
    /// Nothing was left to do.
    AlreadyClear,
    /// The resource was already gone; the record is cleared.
    AlreadyAbsent,
    /// The confirmed resource was deleted; the record is cleared.
    Reaped,
}

impl From<ExhaustedCleanupStatus> for ClearOutcome {
    fn from(status: ExhaustedCleanupStatus) -> Self {
        match status {
            ExhaustedCleanupStatus::AlreadyClear => Self::AlreadyClear,
            ExhaustedCleanupStatus::AlreadyAbsent => Self::AlreadyAbsent,
            ExhaustedCleanupStatus::Reaped => Self::Reaped,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExhaustedSandboxCleared {
    pub version: ProtocolVersion,
    pub outcome: ClearOutcome,
}

/// `POST /v1/operator/volumes/{retire,recover,confirm-destroyed}` (#189):
/// one workspace's volume, bound to the resource UID the operator confirmed
/// in the cluster, such as the claim's `metadata.uid`.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VolumeLifecycleRequest {
    pub version: ProtocolVersion,
    pub tenant: String,
    pub workspace: String,
    pub resource_uid: String,
}

impl Validate for VolumeLifecycleRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        // The UID is checked by the volume backend's own rule.
        self.version.validate()?;
        validate_identifier(&self.tenant)?;
        validate_identifier(&self.workspace)
    }
}

impl std::fmt::Debug for VolumeLifecycleRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VolumeLifecycleRequest { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetireOutcome {
    Retired,
    AlreadyRetired,
}

/// What retiring did, and the key whose destruction destroys the data.
/// Never destroy a key that is not `key_exclusive`: another workspace's
/// volume uses it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeRetired {
    pub version: ProtocolVersion,
    pub outcome: RetireOutcome,
    pub key_name: String,
    pub key_exclusive: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverOutcome {
    Recovered,
    AlreadyActive,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeRecovered {
    pub version: ProtocolVersion,
    pub outcome: RecoverOutcome,
}

/// The retired volume's key, as Key Vault reports it with certainty.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Present,
    SoftDeleted,
    /// The data is unrecoverable.
    Purged,
}

impl From<KeyDestructionState> for KeyState {
    fn from(state: KeyDestructionState) -> Self {
        match state {
            KeyDestructionState::Present => Self::Present,
            KeyDestructionState::SoftDeleted => Self::SoftDeleted,
            KeyDestructionState::Purged => Self::Purged,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeDestruction {
    pub version: ProtocolVersion,
    pub key: KeyState,
}

impl From<ProfileKeyDestruction> for KeyState {
    fn from(state: ProfileKeyDestruction) -> Self {
        match state {
            ProfileKeyDestruction::Present => Self::Present,
            ProfileKeyDestruction::SoftDeleted => Self::SoftDeleted,
            ProfileKeyDestruction::Purged => Self::Purged,
        }
    }
}

/// `POST /v1/operator/browser-profiles/{delete,confirm-destroyed}` (#190):
/// one workspace's browser profile, bound to its profile ID, as the browser
/// audit stream names it.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileRequest {
    pub version: ProtocolVersion,
    pub tenant: String,
    pub workspace: String,
    pub profile_id: String,
}

impl Validate for BrowserProfileRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        // Whether the ID is the workspace's own is checked against the
        // derived ID, after authorization and audit.
        self.version.validate()?;
        validate_identifier(&self.tenant)?;
        validate_identifier(&self.workspace)?;
        validate_identifier(&self.profile_id)?;
        // A profile ID is `bprof_` and a digest; anything else is refused.
        validate_identifier(self.profile_id.strip_prefix("bprof_").unwrap_or_default())
    }
}

impl std::fmt::Debug for BrowserProfileRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BrowserProfileRequest { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileOutcome {
    /// The profile's files were removed.
    Deleted,
    /// It was deleted before.
    AlreadyDeleted,
    /// It had no files; it is closed to its key all the same.
    AlreadyAbsent,
}

impl From<ProfileRemoval> for ProfileOutcome {
    fn from(removal: ProfileRemoval) -> Self {
        match removal {
            ProfileRemoval::Deleted => Self::Deleted,
            ProfileRemoval::AlreadyDeleted => Self::AlreadyDeleted,
            ProfileRemoval::AlreadyAbsent => Self::AlreadyAbsent,
        }
    }
}

/// What deleting did, and the key whose destruction finishes it. Never
/// destroy a key that is not `key_exclusive`: another workspace's profile
/// uses it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileDeleted {
    pub version: ProtocolVersion,
    pub outcome: ProfileOutcome,
    pub key_name: String,
    pub key_exclusive: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileDestruction {
    pub version: ProtocolVersion,
    pub key: KeyState,
}
