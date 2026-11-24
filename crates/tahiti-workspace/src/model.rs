use std::fmt;

use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;

use crate::WorkspaceVolumeError;

const MAX_KEY_REFERENCE_BYTES: usize = 128;
const MAX_COMPUTE_ID_BYTES: usize = 128;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyReference(String);

impl KeyReference {
    /// Creates an opaque key-manager reference, never raw key material.
    ///
    /// # Errors
    ///
    /// Rejects values outside the bounded `keyref_` identifier format.
    pub fn new(value: impl Into<String>) -> Result<Self, WorkspaceVolumeError> {
        let value = value.into();
        let valid = value.starts_with("keyref_")
            && value.len() <= MAX_KEY_REFERENCE_BYTES
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if !valid {
            return Err(WorkspaceVolumeError::invalid_request());
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyReference { redacted: true }")
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct WorkspaceScope {
    tenant: String,
    workspace: String,
}

impl WorkspaceScope {
    pub(crate) fn from_authorization(authorization: &AuthorizationContext) -> Self {
        Self {
            tenant: authorization.tenant().to_owned(),
            workspace: authorization.workspace().to_owned(),
        }
    }

    pub(crate) fn from_parts(tenant: &str, workspace: &str) -> Result<Self, ()> {
        if !valid_scope_value(tenant) || !valid_scope_value(workspace) {
            return Err(());
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
        })
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn owner_binding(&self) -> String {
        digest(
            "tahiti-workspace-owner-v1",
            &[&self.tenant, &self.workspace],
        )
    }

    pub(crate) fn volume_id(&self) -> String {
        format!(
            "vol_{}",
            digest(
                "tahiti-workspace-volume-v1",
                &[&self.tenant, &self.workspace]
            )
        )
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceVolumeTarget {
    pub(crate) volume_id: String,
}

impl WorkspaceVolumeTarget {
    pub(crate) fn new(scope: &WorkspaceScope) -> Self {
        Self {
            volume_id: scope.volume_id(),
        }
    }

    #[must_use]
    pub fn volume_id(&self) -> &str {
        &self.volume_id
    }
}

impl fmt::Debug for WorkspaceVolumeTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceVolumeTarget { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceVolumeAttachment {
    pub(crate) target: WorkspaceVolumeTarget,
    pub(crate) compute_id: String,
}

impl WorkspaceVolumeAttachment {
    #[must_use]
    pub fn target(&self) -> &WorkspaceVolumeTarget {
        &self.target
    }

    #[must_use]
    pub fn compute_id(&self) -> &str {
        &self.compute_id
    }
}

impl fmt::Debug for WorkspaceVolumeAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceVolumeAttachment { redacted: true }")
    }
}

pub(crate) fn validate_compute_id(value: &str) -> Result<(), WorkspaceVolumeError> {
    let bytes = value.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_COMPUTE_ID_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    if !valid {
        return Err(WorkspaceVolumeError::invalid_request());
    }
    Ok(())
}

/// A resource UID: the same bounded, opaque form as a compute ID, which a
/// Kubernetes UID meets.
pub(crate) fn validate_resource_uid(value: &str) -> Result<(), WorkspaceVolumeError> {
    validate_compute_id(value)
}

fn digest(domain: &str, fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    for field in fields {
        hasher.update([0]);
        hasher.update(field.as_bytes());
    }
    let encoded = format!("{:x}", hasher.finalize());
    encoded[..32].to_owned()
}

fn valid_scope_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'/')
        })
}
