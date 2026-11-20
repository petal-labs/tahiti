use std::{fmt, sync::Arc};

use sha2::{Digest, Sha256};

use crate::ArtifactError;

pub const MAX_ARTIFACT_BYTES: usize = 1_048_576;
const MAX_PATH_BYTES: usize = 1_024;
const MAX_ID_BYTES: usize = 128;

#[derive(Clone, Eq, PartialEq)]
pub struct ArtifactScope {
    tenant: String,
    workspace: String,
}

impl ArtifactScope {
    /// Creates a trusted workspace binding for one publisher instance.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized scope values.
    pub fn new(
        tenant: impl Into<String>,
        workspace: impl Into<String>,
    ) -> Result<Self, ArtifactError> {
        let scope = Self {
            tenant: tenant.into(),
            workspace: workspace.into(),
        };
        if !valid_identifier(&scope.tenant) || !valid_identifier(&scope.workspace) {
            return Err(ArtifactError::invalid_request());
        }
        Ok(scope)
    }

    pub(crate) fn matches(&self, tenant: &str, workspace: &str) -> bool {
        self.tenant == tenant && self.workspace == workspace
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn binding(&self) -> String {
        binding(
            "tahiti-artifact-workspace-v1",
            &[&self.tenant, &self.workspace],
        )
    }

    /// Returns the workspace binding that artifact audit records carry, so
    /// other components can scope artifact references the same way.
    #[must_use]
    pub fn workspace_binding(&self) -> String {
        self.binding()
    }
}

impl fmt::Debug for ArtifactScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactScope { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ArtifactPublishRequest {
    path: String,
    expected_sha256: String,
    idempotency_key: String,
}

impl ArtifactPublishRequest {
    /// Creates one bounded, checksum-pinned publication request.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, malformed digests, and invalid idempotency keys.
    pub fn new(
        path: impl Into<String>,
        expected_sha256: impl Into<String>,
        idempotency_key: impl Into<String>,
    ) -> Result<Self, ArtifactError> {
        let request = Self {
            path: path.into(),
            expected_sha256: expected_sha256.into(),
            idempotency_key: idempotency_key.into(),
        };
        if !valid_path(&request.path)
            || !valid_sha256(&request.expected_sha256)
            || !valid_identifier(&request.idempotency_key)
        {
            return Err(ArtifactError::invalid_request());
        }
        Ok(request)
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn expected_sha256(&self) -> &str {
        &self.expected_sha256
    }

    pub(crate) fn receipt_id(&self, scope: &ArtifactScope) -> String {
        binding(
            "tahiti-artifact-receipt-v1",
            &[scope.tenant(), scope.workspace(), &self.idempotency_key],
        )
    }

    pub(crate) fn quarantine_id(&self, scope: &ArtifactScope) -> String {
        binding(
            "tahiti-artifact-quarantine-v1",
            &[scope.tenant(), scope.workspace(), &self.idempotency_key],
        )
    }

    pub(crate) fn source_binding(&self, scope: &ArtifactScope, run: &str) -> String {
        binding(
            "tahiti-artifact-source-v1",
            &[scope.tenant(), scope.workspace(), run, &self.path],
        )
    }
}

impl fmt::Debug for ArtifactPublishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactPublishRequest { redacted: true }")
    }
}

/// A published artifact's stable provenance. It serializes for a durable
/// receipt, and deserializes only after every field is validated.
#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "StoredArtifact")]
pub struct PublishedArtifact {
    artifact_id: String,
    size: u64,
    workspace_binding: String,
    source_binding: String,
    policy_version: String,
    scanner: String,
    scanner_version: String,
    published_at_unix_ms: u64,
}

impl PublishedArtifact {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        artifact_id: String,
        size: u64,
        workspace_binding: String,
        source_binding: String,
        policy_version: String,
        scanner: String,
        scanner_version: String,
        published_at_unix_ms: u64,
    ) -> Self {
        Self {
            artifact_id,
            size,
            workspace_binding,
            source_binding,
            policy_version,
            scanner,
            scanner_version,
            published_at_unix_ms,
        }
    }

    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn workspace_binding(&self) -> &str {
        &self.workspace_binding
    }

    #[must_use]
    pub fn source_binding(&self) -> &str {
        &self.source_binding
    }

    #[must_use]
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    #[must_use]
    pub fn scanner(&self) -> &str {
        &self.scanner
    }

    #[must_use]
    pub fn scanner_version(&self) -> &str {
        &self.scanner_version
    }

    #[must_use]
    pub const fn published_at_unix_ms(&self) -> u64 {
        self.published_at_unix_ms
    }

    #[must_use]
    pub fn verify(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && artifact_id(bytes) == self.artifact_id
    }

    pub(crate) fn publication_binding(&self) -> String {
        binding(
            "tahiti-artifact-publication-v1",
            &[
                &self.artifact_id,
                &self.size.to_string(),
                &self.workspace_binding,
                &self.source_binding,
                &self.policy_version,
                &self.scanner,
                &self.scanner_version,
            ],
        )
    }
}

/// The unvalidated form of a stored [`PublishedArtifact`].
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredArtifact {
    artifact_id: String,
    size: u64,
    workspace_binding: String,
    source_binding: String,
    policy_version: String,
    scanner: String,
    scanner_version: String,
    published_at_unix_ms: u64,
}

impl TryFrom<StoredArtifact> for PublishedArtifact {
    type Error = &'static str;

    fn try_from(stored: StoredArtifact) -> Result<Self, Self::Error> {
        let hex = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        let valid = stored.artifact_id.strip_prefix("sha256:").is_some_and(hex)
            && stored.size <= MAX_ARTIFACT_BYTES as u64
            && hex(&stored.workspace_binding)
            && hex(&stored.source_binding)
            && valid_metadata(&stored.policy_version)
            && valid_metadata(&stored.scanner)
            && valid_metadata(&stored.scanner_version)
            && stored.published_at_unix_ms != 0;
        if !valid {
            return Err("invalid stored artifact");
        }
        Ok(Self::new(
            stored.artifact_id,
            stored.size,
            stored.workspace_binding,
            stored.source_binding,
            stored.policy_version,
            stored.scanner,
            stored.scanner_version,
            stored.published_at_unix_ms,
        ))
    }
}

impl fmt::Debug for PublishedArtifact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublishedArtifact { redacted: true }")
    }
}

pub(crate) fn artifact_id(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(crate) fn valid_metadata(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

pub(crate) fn binding(domain: &str, fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    for field in fields {
        hasher.update([0]);
        hasher.update(field.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

pub(crate) fn immutable_bytes(bytes: Vec<u8>) -> Arc<[u8]> {
    Arc::from(bytes)
}

fn valid_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PATH_BYTES
        && !value.starts_with('/')
        && value.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component.len() <= 255
                && !component.contains('\0')
        })
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

fn valid_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact() -> PublishedArtifact {
        PublishedArtifact::new(
            artifact_id(b"output"),
            6,
            "a".repeat(64),
            "b".repeat(64),
            "policy-v1".to_owned(),
            "defender-for-storage".to_owned(),
            "malware-scanning".to_owned(),
            7,
        )
    }

    /// The durable receipt schema: a change here changes what stored
    /// receipts mean, so it must be deliberate.
    #[test]
    fn a_published_artifact_round_trips_and_its_schema_is_stable() {
        let value = serde_json::to_value(artifact()).expect("json");
        assert_eq!(
            value,
            serde_json::json!({
                "artifact_id": artifact_id(b"output"),
                "size": 6,
                "workspace_binding": "a".repeat(64),
                "source_binding": "b".repeat(64),
                "policy_version": "policy-v1",
                "scanner": "defender-for-storage",
                "scanner_version": "malware-scanning",
                "published_at_unix_ms": 7
            })
        );
        let decoded: PublishedArtifact = serde_json::from_value(value).expect("decoded");
        assert_eq!(decoded, artifact());
    }

    #[test]
    fn a_stored_artifact_is_validated_before_use() {
        let good = serde_json::to_value(artifact()).expect("json");
        for (field, value) in [
            ("artifact_id", serde_json::json!("md5:abc")),
            ("size", serde_json::json!(MAX_ARTIFACT_BYTES + 1)),
            ("workspace_binding", serde_json::json!("short")),
            ("source_binding", serde_json::json!("B".repeat(64))),
            ("policy_version", serde_json::json!("Policy V1")),
            ("scanner", serde_json::json!("")),
            ("published_at_unix_ms", serde_json::json!(0)),
            ("unknown", serde_json::json!(true)),
        ] {
            let mut stored = good.clone();
            stored[field] = value;
            assert!(
                serde_json::from_value::<PublishedArtifact>(stored).is_err(),
                "{field}"
            );
        }
    }
}
